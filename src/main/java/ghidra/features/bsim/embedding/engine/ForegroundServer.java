package ghidra.features.bsim.embedding.engine;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.net.BindException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.TypeAdapter;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import ghidra.features.bsim.embedding.engine.launcher.OwnerOnlyFiles;
import ghidra.features.bsim.embedding.engine.launcher.ServerLaunch;

/** Owns a foreground child and keeps its native output out of CLI diagnostics. */
final class ForegroundServer implements AutoCloseable {
	enum Failure { BIND, CUDA, CUDA_OFFLOAD_UNCONFIRMED, AUTH_UNVERIFIED, OTHER }

	static final class StopFailure extends RuntimeException {
		StopFailure() {
			super("Could not stop all owned foreground processes.");
		}
	}

	record Binding(String host, int port, URI url) {}

	@FunctionalInterface
	interface ProcessStarter {
		Process start(ProcessBuilder builder) throws IOException;
	}

	private static final Duration DEVICE_TIMEOUT = Duration.ofSeconds(10);
	private static final long POLL_NANOS = Duration.ofMillis(100).toNanos();
	private static final int MAX_LINE = 4096;
	private static final Pattern LISTENING = Pattern.compile(
		"listening on http://(\\[[^\\]]+\\]|[^\\s/]+):([0-9]{1,5})(?=$|[\\s/,])");
	private static final Pattern LISTENER_FAILURE = Pattern.compile(
		"(?:[0-9.]+ E )?srv\\s+start: (?:couldn't bind HTTP server socket, hostname: .+, port: [0-9]+"
			+ "|couldn't start HTTP listener on \\S+)");
	// llama.cpp's info lines can include a severity letter and a minutes.seconds.ms.us timestamp.
	private static final String INFO_PREFIX = "(?:(?:[0-9]+\\.[0-9]{2}\\.[0-9]{3}\\.[0-9]{3} )?I )?";
	// The pinned SRV_INF macro prints two spaces and truncates server_on_listening to 12 characters.
	private static final Pattern KIT_LISTENING = Pattern.compile(INFO_PREFIX +
		"srv {1,2}server_on_li: listening on http://([0-9.]+|\\[[0-9A-Fa-f:.]+(?:%[\\w.-]+)?\\]):([0-9]{1,5})");
	private static final Pattern CUDA_DEVICE = Pattern.compile(INFO_PREFIX +
		"llama_prepare_model_devices: using device CUDA[0-9]+ \\(.+\\) \\(.*\\) - [0-9]+ MiB free");
	private static final Pattern OFFLOADED_LAYERS = Pattern.compile(INFO_PREFIX +
		"load_tensors: offloaded ([0-9]+)/([0-9]+) layers to GPU");
	private static final Pattern NUMERIC_ADDRESS = Pattern.compile("[0-9A-Fa-f.:]+(?:%[\\w.-]+)?");
	// Ghidra 12.0 ships Gson 2.9.0 (no Strictness, no records); a new JsonReader is strict on every
	// supported Gson version, and the element adapter keeps that strictness.
	private static final TypeAdapter<JsonElement> JSON = new Gson().getAdapter(JsonElement.class);

	private final ProcessStarter starter;
	private final Duration startupTimeout;
	private volatile boolean closed;
	private Child owned;
	private Path keyDirectory;
	private boolean keyFileCreated;

	ForegroundServer() {
		this(ProcessBuilder::start, EngineDefaults.START_TIMEOUT);
	}

	ForegroundServer(ProcessStarter starter, Duration startupTimeout) {
		this.starter = starter;
		this.startupTimeout = startupTimeout;
	}

	Duration startupTimeout() {
		return startupTimeout;
	}

	boolean cancelled() {
		return closed;
	}

	Binding bind(InetAddress address, int requestedPort) throws IOException {
		try (var socket = new ServerSocket()) {
			socket.setReuseAddress(false);
			socket.bind(new InetSocketAddress(address, requestedPort));
			return describeBinding(address, socket.getLocalPort());
		}
		catch (BindException e) {
			throw new IOException(requestedPort == 0 ? "Could not reserve an automatic port." :
				"Could not bind port " + requestedPort + ". Choose a free port with --port.");
		}
	}

	static Binding describeBinding(InetAddress address, int port) throws IOException {
		String numeric = address.getHostAddress();
		String reachable = address.isAnyLocalAddress() ?
			(address instanceof Inet6Address ? "::1" : "127.0.0.1") : numeric;
		try {
			return new Binding(numeric, port, new URI("http", null, reachable, port, null, null, null));
		}
		catch (URISyntaxException e) {
			throw new IOException("Could not form a URL for the bind address.");
		}
	}

	Optional<Boolean> probeCuda(List<String> executable, List<Path> parts) throws InterruptedException {
		var args = new ArrayList<>(executable);
		args.add("--list-devices");
		try {
			Child child = startChild(args, parts, null, null, true, false);
			if (!child.process.waitFor(DEVICE_TIMEOUT.toNanos(), TimeUnit.NANOSECONDS) ||
					child.process.exitValue() != 0) {
				return Optional.empty();
			}
			child.output.join(Duration.ofSeconds(1));
			return child.devices;
		}
		catch (IOException e) {
			return Optional.empty();
		}
		finally {
			stop();
		}
	}

	Process start(List<String> argv, List<Path> parts, String key, Binding binding, boolean requireCuda)
			throws IOException {
		return startChild(argv, parts, key, binding, false, requireCuda).process;
	}

	private synchronized Child startChild(List<String> argv, List<Path> parts, String key,
			Binding binding, boolean deviceProbe, boolean requireCuda) throws IOException {
		ensureOpen();
		if (owned != null) {
			throw new IllegalStateException("A foreground process is already registered.");
		}
		Process process = starter.start(ServerLaunch.process(argv, parts, key));
		owned = new Child(process, binding, deviceProbe, requireCuda);
		return owned;
	}

	boolean awaitReady(Process process, Binding binding, String alias, String key, Duration timeout,
			boolean requireCuda) throws InterruptedException {
		Child child = owner(process);
		if (child == null) {
			return false;
		}
		long deadline = System.nanoTime() + timeout.toNanos();
		while (active(process, deadline) && !child.bindFailure && !child.listening(binding)) {
			pause(deadline);
		}
		if (!canProbe(child, binding, deadline) || (requireCuda && !cudaOffloadConfirmed(process))) {
			return false;
		}
		// A port can be rebound while the child is still alive. Keep the health request
		// and authenticated probe on one connection, with no reconnect on failure.
		try (var probe = new ForegroundReadiness(binding.url(), deadline)) {
			var health = probe.getHealth(deadline);
			while (health.status() == 503 && health.reusable() && canProbe(child, binding, deadline)) {
				pause(deadline);
				if (!canProbe(child, binding, deadline)) {
					return false;
				}
				health = probe.getHealth(deadline);
			}
			if (!health.ok() || !health.reusable() || !canProbe(child, binding, deadline)) {
				return false;
			}
			var request = new JsonObject();
			request.addProperty("model", alias);
			request.addProperty("input", "readiness probe");
			String body = request.toString();
			var embedding = probe.embed(body, key, deadline);
			if (!embedding.ok() || !validEmbedding(embedding.body()) || !canProbe(child, binding, deadline)) {
				return false;
			}
			if (!requireCuda) {
				return true;
			}
			if (!embedding.reusable()) {
				return false;
			}
			var unauthenticated = probe.embed(body, null, deadline);
			child.authUnverified = unauthenticated.status() != 401 && unauthenticated.status() != 403;
			return !child.authUnverified && canProbe(child, binding, deadline);
		}
		catch (IOException e) {
			return false;
		}
	}

	private boolean canProbe(Child child, Binding binding, long deadline) {
		return active(child.process, deadline) && child.listening(binding);
	}

	private boolean active(Process process, long deadline) {
		return !closed && System.nanoTime() - deadline < 0 && alive(process);
	}

	private synchronized boolean alive(Process process) {
		return owned != null && owned.process == process && process.isAlive();
	}

	private static void pause(long deadline) throws InterruptedException {
		long delay = Math.min(deadline - System.nanoTime(), POLL_NANOS);
		if (delay > 0) {
			TimeUnit.NANOSECONDS.sleep(delay);
		}
	}

	static boolean validEmbedding(byte[] result) {
		try (var reader = new JsonReader(new StringReader(new String(result, StandardCharsets.UTF_8)))) {
			JsonElement parsed = JSON.read(reader);
			if (reader.peek() != JsonToken.END_DOCUMENT || !parsed.isJsonObject()) {
				return false;
			}
			var vector = parsed.getAsJsonObject().getAsJsonArray("data").get(0).getAsJsonObject()
				.getAsJsonArray("embedding");
			if (vector.isEmpty()) {
				return false;
			}
			for (var element : vector) {
				if (!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber() ||
						!Double.isFinite(element.getAsDouble())) {
					return false;
				}
			}
			return true;
		}
		catch (RuntimeException | IOException e) {
			return false;
		}
	}

	Failure failure(Process process) throws InterruptedException {
		Child child = owner(process);
		if (child == null) {
			return Failure.OTHER;
		}
		if (child.bindFailure) {
			return Failure.BIND;
		}
		if (child.authUnverified) {
			return Failure.AUTH_UNVERIFIED;
		}
		if (process.isAlive() || process.exitValue() == 0) {
			return Failure.OTHER;
		}
		child.output.join(Duration.ofSeconds(1));
		return child.bindFailure ? Failure.BIND : child.cudaFailure ? Failure.CUDA : Failure.OTHER;
	}

	boolean cudaOffloadConfirmed(Process process) {
		Child child = owner(process);
		Announcement announcement = child == null ? null : child.announcement;
		return announcement != null && announcement.cudaOffloadConfirmed();
	}

	private synchronized Child owner(Process process) {
		return owned != null && owned.process == process ? owned : null;
	}

	synchronized boolean publishReady(Process process, Runnable publication) {
		if (closed || !alive(process) || owned.bindFailure) {
			return false;
		}
		publication.run();
		return true;
	}

	synchronized Path createKeyFile(Path tempRoot, String key) throws IOException {
		ensureOpen();
		keyDirectory = Files.createTempDirectory(tempRoot, "ebsim-serve-");
		OwnerOnlyFiles.createPrivateDirectories(keyDirectory);
		Path file = keyDirectory.resolve("api-key");
		OwnerOnlyFiles.createPrivateFile(file);
		keyFileCreated = true;
		Files.writeString(file, key, StandardCharsets.UTF_8);
		return file;
	}

	private void ensureOpen() throws IOException {
		if (closed) {
			throw new IOException("Foreground serving was stopped.");
		}
	}

	synchronized void stop() {
		if (owned == null) {
			return;
		}
		owned.snapshotDescendants();
		awaitExit(owned, Duration.ofSeconds(2), false);
		if (owned.hasLiveProcesses()) {
			awaitExit(owned, Duration.ofSeconds(3), true);
		}
		if (owned.hasLiveProcesses()) {
			throw new StopFailure();
		}
		owned = null;
	}

	private static void awaitExit(Child child, Duration timeout, boolean force) {
		long deadline = System.nanoTime() + timeout.toNanos();
		boolean interrupted = Thread.interrupted();
		try {
			child.terminate(force);
			while (child.hasLiveProcesses() && System.nanoTime() - deadline < 0) {
				try {
					Thread.sleep(20);
				}
				catch (InterruptedException e) {
					interrupted = true;
				}
			}
		}
		finally {
			if (interrupted) {
				Thread.currentThread().interrupt();
			}
		}
	}

	@Override
	public synchronized void close() {
		closed = true;
		try {
			stop();
		}
		finally {
			if (keyDirectory != null) {
				Path file = keyDirectory.resolve("api-key");
				if (keyFileCreated) {
					deleteTemporary(file);
				}
				deleteTemporary(keyDirectory);
				keyDirectory = null;
			}
		}
	}

	private static void deleteTemporary(Path path) {
		try {
			Files.deleteIfExists(path);
		}
		catch (IOException e) {
			path.toFile().deleteOnExit();
		}
	}

	private static final class Child {
		private final Process process;
		private final boolean requireCuda;
		private List<ProcessHandle> descendants;
		private final Thread output;
		private volatile boolean bindFailure;
		private volatile boolean cudaFailure;
		private boolean authUnverified;
		private volatile Optional<Boolean> devices = Optional.empty();
		private volatile Announcement announcement;
		// Only the output reader updates evidence. It publishes the verdict with the announcement.
		private boolean cudaDevice;
		private boolean positiveOffload;
		private boolean invalidOffload;

		Child(Process process, Binding binding, boolean deviceProbe, boolean requireCuda) {
			this.process = process;
			this.requireCuda = requireCuda;
			this.output = Thread.ofVirtual().start(() -> drain(binding, deviceProbe));
		}

		void snapshotDescendants() {
			if (descendants != null) {
				return;
			}
			// llama-server starts no child processes. A descendant reparented before
			// this shutdown snapshot is outside foreground cleanup's scope.
			try {
				descendants = process.isAlive() ? process.descendants().toList() : List.of();
			}
			catch (RuntimeException e) {
				// Some sandboxes deny enumeration. The direct child can still be stopped.
				descendants = List.of();
			}
		}

		boolean hasLiveProcesses() {
			return process.isAlive() || descendants.stream().anyMatch(ProcessHandle::isAlive);
		}

		void terminate(boolean force) {
			for (var helper : descendants) {
				terminate(helper, force);
			}
			terminate(process.toHandle(), force);
		}

		private static void terminate(ProcessHandle handle, boolean force) {
			if (handle.isAlive()) {
				if (force) {
					handle.destroyForcibly();
				}
				else {
					handle.destroy();
				}
			}
		}

		boolean listening(Binding binding) {
			Announcement address = announcement;
			return !bindFailure && address != null && address.port() == binding.port() &&
				address.host().equals(binding.host());
		}

		private void drain(Binding binding, boolean deviceProbe) {
			try (var reader = new BufferedReader(new InputStreamReader(
					process.getInputStream(), StandardCharsets.UTF_8))) {
				// A native child can write an arbitrarily long line. Discard it as a unit.
				var line = new StringBuilder();
				boolean oversized = false;
				for (int c; (c = reader.read()) != -1;) {
					if (c == '\n') {
						if (!oversized) {
							classify(line.toString().strip(), binding, deviceProbe);
						}
						line.setLength(0);
						oversized = false;
					}
					else if (line.length() < MAX_LINE) {
						line.append((char) c);
					}
					else {
						oversized = true;
					}
				}
				if (!oversized && !line.isEmpty()) {
					classify(line.toString().strip(), binding, deviceProbe);
				}
			}
			catch (IOException e) {
				// The owned process can close its pipe during shutdown.
			}
		}

		private void classify(String line, Binding binding, boolean deviceProbe) {
			if (deviceProbe) {
				if (!devices.orElse(false)) {
					devices = ServerLaunch.cudaDevices(0, List.of(line)).or(() -> devices);
				}
				return;
			}
			cudaFailure |= ServerLaunch.isCudaStartupError(line);
			if (announcement != null) {
				return;
			}
			if (LISTENER_FAILURE.matcher(line).matches()) {
				bindFailure = true;
			}
			recordCudaEvidence(line);
			var match = (requireCuda ? KIT_LISTENING : LISTENING).matcher(line);
			if (requireCuda ? match.matches() : match.find()) {
				String host = match.group(1).replace("[", "").replace("]", "");
				int port = Integer.parseInt(match.group(2));
				if (NUMERIC_ADDRESS.matcher(host).matches()) {
					try {
						String numeric = InetAddress.getByName(host).getHostAddress();
						if (binding == null || (binding.port() == port && binding.host().equals(numeric))) {
							announcement = new Announcement(numeric, port,
								cudaDevice && positiveOffload && !invalidOffload);
						}
					}
					catch (IOException e) {
						// An unrecognized listening line never qualifies the child for a probe.
					}
				}
			}
		}

		private void recordCudaEvidence(String line) {
			cudaDevice |= CUDA_DEVICE.matcher(line).matches();
			var offload = OFFLOADED_LAYERS.matcher(line);
			if (offload.matches()) {
				try {
					int layers = Integer.parseInt(offload.group(1));
					int total = Integer.parseInt(offload.group(2));
					boolean positive = layers > 0 && layers <= total;
					positiveOffload |= positive;
					invalidOffload |= !positive;
				}
				catch (NumberFormatException e) {
					invalidOffload = true;
				}
			}
		}
	}

	private record Announcement(String host, int port, boolean cudaOffloadConfirmed) {}
}
