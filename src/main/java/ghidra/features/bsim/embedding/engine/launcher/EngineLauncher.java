package ghidra.features.bsim.embedding.engine.launcher;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.APPEND;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.channels.FileChannel;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/** Dedicated JVM that owns, monitors and stops one local model server. */
public final class EngineLauncher {
	public static final Duration START_TIMEOUT = Duration.ofSeconds(90);
	public static final int CUDA_STARTUP_EXIT = 2;
	public static final String CUDA_NO_DEVICE = "The engine server reported no CUDA device.";
	public static final String CUDA_MEMORY_FAILURE = "The CUDA server reported insufficient memory.";
	public static final String CUDA_RUNTIME_FAILURE = "The server reported a CUDA runtime error.";
	public static final String READINESS_TIMEOUT = "Engine server did not become ready within the startup limits.";
	public static final Duration POLL_INTERVAL = Duration.ofSeconds(5);
	public static final String STATUS_FILE_NAME = "status.properties";
	public static final String IDLE_STOP_UNAVAILABLE = "idleStopUnavailable";
	public static final String UNRESPONSIVE = "unresponsive";
	public static final String STATUS_LAUNCHER_TOKEN = "launcherToken";
	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(2);
	private static final String HOST = "127.0.0.1";
	private static final Pattern STARTUP_GPU = Pattern.compile(
		"llama_prepare_model_devices: using device ((?:CUDA|MTL)\\d+) \\((.+?)\\) \\(");
	private static final Pattern NO_GPU_LAYERS = Pattern.compile(
		"\\bload_tensors:\\s+offloaded 0/\\d+ layers to GPU\\b");
	private static final String UNKNOWN_DEVICE = "unknown";
	private static final boolean WINDOWS = System.getProperty("os.name").startsWith("Windows");
	public static final int STOP_REQUEST = 1;

	// The OS releases the lifetime lock when this JVM exits, after child cleanup.
	private static AliveLock lifetime;

	private final Path runDir;
	private final Path portPath;
	private final Path engineLog;
	private final Path serverOutput;
	private final Duration healthFailureWindow;
	private final HttpClient http = HttpClient.newBuilder().proxy(ProxySelector.of(null))
		.connectTimeout(REQUEST_TIMEOUT).build();

	private Process owned;
	private boolean ownedIsServer;
	private boolean stopping;
	private boolean published;
	private boolean startupCancelled;

	private EngineLauncher(Path runDir, Duration healthFailureWindow) {
		this.runDir = runDir;
		this.healthFailureWindow = healthFailureWindow;
		portPath = runDir.resolve(PortFile.FILE_NAME);
		engineLog = runDir.resolve("engine.log");
		serverOutput = runDir.resolve("server-output.log");
	}

	public static void main(String[] args) {
		runMain(args, IdleWatch.HEALTH_FAILURE_WINDOW);
	}

	static void runMain(String[] args, Duration healthFailureWindow) {
		if (args.length != 1) {
			System.err.println("Expected the engine run folder.");
			System.exit(1);
			return;
		}
		Path dir = Path.of(args[0]).toAbsolutePath().normalize();
		int exit = 1;
		try {
			lifetime = takeLifetimeLock(dir);
			ignoreHangup(dir);
			OwnerOnlyFiles.ensurePrivateFile(dir.resolve("launcher.log"));
			EngineLauncher launcher = new EngineLauncher(dir, healthFailureWindow);
			Runtime.getRuntime().addShutdownHook(new Thread(launcher::cleanup, "engine-shutdown"));
			Thread.ofVirtual().start(launcher::watchForStopRequest);
			try {
				launcher.run();
				exit = 0;
			}
			catch (IOException | RuntimeException | InterruptedException e) {
				launcher.cleanup();
				if (!launcher.startupCancelled()) {
					throw e;
				}
				exit = 0;
			}
			finally {
				launcher.cleanup();
			}
			if (launcher.startupCancelled()) {
				log(dir, "Engine startup cancelled.");
			}
		}
		catch (LaunchFailure e) {
			log(dir, e.getMessage());
			if (e.cudaFailure) {
				exit = CUDA_STARTUP_EXIT;
			}
		}
		catch (Exception e) {
			log(dir, "Engine launcher failed (" + e.getClass().getSimpleName() + ").");
			if (e instanceof InterruptedException) {
				Thread.currentThread().interrupt();
			}
		}
		System.exit(exit);
	}

	private static AliveLock takeLifetimeLock(Path dir) throws IOException {
		Path guard = dir.resolve(StartLockTiming.GUARD_NAME);
		if (!Files.isRegularFile(guard, NOFOLLOW_LINKS)) {
			throw new LaunchFailure("Engine launcher requires the client's start lock.");
		}
		// Marker withdrawal and lifetime-lock acquisition must be ordered even when start is cancelled.
		try (var channel = FileChannel.open(guard, WRITE, NOFOLLOW_LINKS); var held = channel.lock()) {
			requireStartLock(dir);
			return AliveLock.hold(dir);
		}
	}

	private void watchForStopRequest() {
		try {
			if (System.in.read() == STOP_REQUEST) {
				acceptStartupStop();
			}
		}
		catch (IOException e) {
			// The client can exit while the launcher continues to serve other clients.
		}
	}

	private synchronized void acceptStartupStop() {
		if (!published && !stopping) {
			startupCancelled = true;
			stopOwned();
		}
	}

	private synchronized boolean startupCancelled() {
		return startupCancelled;
	}

	private static void requireStartLock(Path dir) throws IOException {
		// The launcher package reads the marker without loading the client.
		try (var reader = Files.newInputStream(dir.resolve("start.lock"), NOFOLLOW_LINKS)) {
			List<String> lines = new String(reader.readNBytes(128), java.nio.charset.StandardCharsets.UTF_8)
				.lines().toList();
			if (lines.size() == 2 && AliveLock.validToken(lines.getLast())) {
				Instant created = Instant.parse(lines.getFirst());
				if (created.isAfter(Instant.now().minus(StartLockTiming.STALE_AFTER))) {
					return;
				}
			}
		}
		catch (IOException | java.time.format.DateTimeParseException e) {
			throw new LaunchFailure("Engine launcher requires the client's start lock.");
		}
		throw new LaunchFailure("Engine launcher requires the client's start lock.");
	}

	private static void ignoreHangup(Path dir) {
		if (WINDOWS) {
			return;
		}
		try {
			// The platform signal API is in the JDK's jdk.unsupported module.
			Class<?> signal = Class.forName("sun.misc.Signal");
			Class<?> handler = Class.forName("sun.misc.SignalHandler");
			Object hup = signal.getConstructor(String.class).newInstance("HUP");
			signal.getMethod("handle", signal, handler).invoke(null, hup, handler.getField("SIG_IGN").get(null));
		}
		catch (ReflectiveOperationException | LinkageError | SecurityException e) {
			log(dir, "Could not ignore SIGHUP (" + e.getClass().getSimpleName() + ").");
		}
	}

	private void run() throws IOException, InterruptedException {
		long deadline = System.nanoTime() + START_TIMEOUT.toNanos();
		LaunchSpec spec = LaunchSpec.read(runDir.resolve(LaunchSpec.FILE_NAME));
		if (!runDir.equals(spec.runDir().toAbsolutePath().normalize()) ||
				spec.modelSha256().isEmpty() || spec.modelPath().getFileName() == null) {
			throw new LaunchFailure("Launch specification is missing the run folder or verified artifacts.");
		}
		byte[] random = new byte[32];
		new SecureRandom().nextBytes(random);
		String key = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
		Set<Integer> tried = new HashSet<>();
		for (int attempt = 0; attempt < 3 && remaining(deadline) > 0; attempt++) {
			if (startupCancelled()) {
				return;
			}
			int port = choosePort(tried);
			// Validate the artifact identity before starting a process.
			portRecord(spec, port, key, UNKNOWN_DEVICE);
			if (attempt == 0 && spec.cudaRequired()) {
				Optional<Boolean> probed = probeDevice(spec);
				if (probed.isEmpty()) {
					probed = probeDevice(spec);
				}
				if (probed.equals(Optional.of(false))) {
					throw new LaunchFailure(CUDA_NO_DEVICE, true);
				}
			}
			Files.deleteIfExists(engineLog);
			ProcessBuilder builder = serverBuilder(spec, spec.serverArgs(port), key);
			builder.redirectOutput(serverOutput.toFile());
			Process child = start(builder, true);
			if (awaitReady(child, port, deadline)) {
				String device = startupDevice(engineLog);
				if (device.equals(UNKNOWN_DEVICE)) {
					device = startupDevice(serverOutput);
				}
				PortFile.Record record = portRecord(spec, port, key, device);
				if (!publish(child, record)) {
					if (startupCancelled()) {
						return;
					}
					throw new LaunchFailure("Engine server exited before publishing readiness.");
				}
				monitor(child, record, spec);
				return;
			}
			if (startupCancelled()) {
				return;
			}
			if (child.isAlive()) {
				break;
			}
			if (!logged(ServerLaunch::isBindFailure)) {
				ownedIsServer = false;
				String reason = "";
				if (spec.cudaRequired()) {
					if (logged(ServerLaunch::isCudaMemoryError)) {
						reason = CUDA_MEMORY_FAILURE;
					}
					else if (logged(ServerLaunch::isCudaStartupError)) {
						reason = CUDA_RUNTIME_FAILURE;
					}
				}
				throw new LaunchFailure("Engine server exited before readiness with code " +
					child.exitValue() + ". " + (reason.isEmpty() ? "" : reason + " ") +
					"See engine.log or server-output.log.", !reason.isEmpty());
			}
			int attempts = attempt + 1;
			if (attempts == 3 || remaining(deadline) == 0) {
				throw new LaunchFailure("Engine server could not bind after " + attempts +
					" attempts on " + HOST + ". See engine.log or server-output.log.");
			}
			log(runDir, "Engine server could not bind its loopback port. Trying another port.");
			stopOwned();
		}
		throw new LaunchFailure(READINESS_TIMEOUT);
	}

	private static PortFile.Record portRecord(LaunchSpec spec, int port, String key, String device)
			throws LaunchFailure {
		try {
			return new PortFile.Record(port, key, spec.modelPath().getFileName().toString(),
				spec.modelSha256(), spec.build(), device, System.currentTimeMillis(),
				Math.toIntExact((spec.idleSeconds() + 59L) / 60), lifetime.launcherToken(), true);
		}
		catch (IllegalArgumentException e) {
			throw new LaunchFailure("Invalid model filename or artifact identity in the launch specification.");
		}
	}

	private Optional<Boolean> probeDevice(LaunchSpec spec) throws InterruptedException {
		if (spec.cpuOnly()) {
			return Optional.of(false);
		}
		List<String> command = new ArrayList<>(spec.serverCommand());
		command.add("--list-devices");
		try {
			Path output = Files.createTempFile(runDir, ".devices-", ".log");
			try {
				Process probe = start(serverBuilder(spec, command, null).redirectOutput(output.toFile()), false);
				if (probe.waitFor(10, TimeUnit.SECONDS) && probe.exitValue() == 0) {
					try (var reader = Files.newBufferedReader(output, Charset.defaultCharset())) {
						return ServerLaunch.cudaDevices(reader.lines().iterator());
					}
					catch (UncheckedIOException e) {
						throw e.getCause();
					}
				}
			}
			finally {
				stopOwned();
				Files.deleteIfExists(output);
			}
		}
		catch (IOException e) {
			log(runDir, "Engine device check failed (" + e.getClass().getSimpleName() + ").");
		}
		return Optional.empty();
	}

	private static ProcessBuilder serverBuilder(LaunchSpec spec, List<String> command, String key) {
		return ServerLaunch.process(command, spec.partFolders(), key);
	}

	private synchronized Process start(ProcessBuilder builder, boolean server) throws IOException {
		if (stopping || startupCancelled) {
			throw new LaunchFailure("Engine launcher is shutting down.");
		}
		owned = builder.redirectInput(ProcessBuilder.Redirect.from(
			new File(WINDOWS ? "NUL" : "/dev/null"))).start();
		ownedIsServer = server;
		return owned;
	}

	private static int choosePort(Set<Integer> tried) throws IOException {
		while (true) {
			try (ServerSocket socket = new ServerSocket()) {
				socket.bind(new InetSocketAddress(HOST, 0));
				int port = socket.getLocalPort();
				if (tried.add(port)) {
					return port;
				}
			}
		}
	}

	private boolean awaitReady(Process child, int port, long deadline)
			throws IOException, InterruptedException {
		Predicate<String> listening =
			Pattern.compile("listening on http://127\\.0\\.0\\.1:" + port + "(?![0-9])").asPredicate();
		boolean announced = false;
		while (!startupCancelled() && child.isAlive() && remaining(deadline) > 0) {
			announced = announced || logged(listening);
			// A failed bind can leave another program serving the selected port.
			if (announced && child.isAlive() &&
					healthy(port, Math.min(REQUEST_TIMEOUT.toMillis(), remaining(deadline)))) {
				return child.isAlive();
			}
			child.waitFor(Math.min(100, remaining(deadline)), TimeUnit.MILLISECONDS);
		}
		return false;
	}

	private boolean logged(Predicate<String> matches) throws IOException {
		return logged(engineLog, matches) || logged(serverOutput, matches);
	}

	private static String startupDevice(Path file) throws IOException {
		if (!Files.isRegularFile(file, NOFOLLOW_LINKS)) {
			return UNKNOWN_DEVICE;
		}
		String gpu = null;
		try (var reader = new BufferedReader(new InputStreamReader(
				Files.newInputStream(file, NOFOLLOW_LINKS), Charset.defaultCharset()))) {
			String line;
			while ((line = reader.readLine()) != null) {
				// A GPU may be announced even when the model is configured for CPU.
				if (NO_GPU_LAYERS.matcher(line).find()) {
					return "CPU";
				}
				var match = STARTUP_GPU.matcher(line);
				if (gpu == null && match.find()) {
					gpu = match.group(1) + ": " + match.group(2);
				}
			}
		}
		return gpu != null ? gpu : UNKNOWN_DEVICE;
	}

	private static boolean logged(Path file, Predicate<String> matches) throws IOException {
		if (!Files.isRegularFile(file, NOFOLLOW_LINKS)) {
			return false;
		}
		try (var reader = new BufferedReader(new InputStreamReader(
				Files.newInputStream(file, NOFOLLOW_LINKS), Charset.defaultCharset()))) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (matches.test(line)) {
					return true;
				}
			}
		}
		return false;
	}

	private boolean publish(Process child, PortFile.Record record) throws IOException {
		Path guard = runDir.resolve(StartLockTiming.GUARD_NAME);
		try (var channel = FileChannel.open(guard, WRITE, NOFOLLOW_LINKS); var held = channel.lock()) {
			synchronized (this) {
				if (stopping || startupCancelled || !child.isAlive()) {
					return false;
				}
				// Keep the latch until the next launch, including while an idle stop withdraws the port.
				try {
					StartLockTiming.markPublished(channel);
					PortFile.write(portPath, record);
				}
				catch (IOException | RuntimeException e) {
					try {
						channel.truncate(0);
					}
					catch (IOException rollback) {
						e.addSuppressed(rollback);
					}
					throw e;
				}
				published = true;
				return true;
			}
		}
	}

	private void monitor(Process child, PortFile.Record record, LaunchSpec spec)
			throws IOException, InterruptedException {
		IdleWatch watch = new IdleWatch(Duration.ofSeconds(spec.idleSeconds()), healthFailureWindow,
			System::nanoTime);
		long interval = Math.min(POLL_INTERVAL.toMillis(), spec.idleSeconds() * 500L);
		boolean idleWarningLogged = false;
		while (child.isAlive()) {
			if (StopRequest.matches(runDir, record.launcherToken())) {
				break;
			}
			if (poll(child, record, watch) == IdleWatch.Decision.STOP_IDLE &&
					(StopRequest.matches(runDir, record.launcherToken()) ||
						poll(child, record, watch) == IdleWatch.Decision.STOP_IDLE)) {
				break;
			}
			boolean idleStopUnavailable = watch.idleStopUnavailable();
			if (idleStopUnavailable && !idleWarningLogged) {
				log(runDir, "Idle stop unavailable. Health checks answer, but engine metrics have " +
					"been unavailable for the idle timeout.");
				idleWarningLogged = true;
			}
			writeStatus(child, "running", idleStopUnavailable, watch.unresponsive());
			if (child.waitFor(interval, TimeUnit.MILLISECONDS)) {
				break;
			}
		}
		boolean manual = withdrawPort(record.launcherToken());
		if (child.isAlive()) {
			writeStatus(child, "stopping", false, false);
		}
		stopOwned();
		writeStatus(child, "stopped", false, false);
		try {
			StopRequest.clear(runDir);
			if (manual) {
				StopRequest.complete(runDir, record.launcherToken());
			}
		}
		catch (IOException e) {
			log(runDir, "Could not finalize the engine stop request (" + e.getClass().getSimpleName() + ").");
		}
	}

	private boolean withdrawPort(String token) throws IOException {
		Path guard = runDir.resolve(StartLockTiming.GUARD_NAME);
		try (var channel = FileChannel.open(guard, WRITE, NOFOLLOW_LINKS); var held = channel.lock()) {
			// A requester that wins the guard may publish right up to port withdrawal.
			boolean manual = StopRequest.matches(runDir, token);
			PortFile.delete(portPath);
			return manual;
		}
	}

	private IdleWatch.Decision poll(Process child, PortFile.Record record, IdleWatch watch)
			throws InterruptedException {
		boolean healthy = child.isAlive() && healthy(record.port(), REQUEST_TIMEOUT.toMillis());
		// Sample after health so a slow health check cannot age the metrics used to stop.
		return watch.observe(sample(child, record), healthy);
	}

	private boolean healthy(int port, long timeoutMillis) throws InterruptedException {
		return request(port, "/health", null, HttpResponse.BodyHandlers.replacing(Boolean.TRUE),
			timeoutMillis).isPresent();
	}

	private Optional<Metrics.Sample> sample(Process child, PortFile.Record record) throws InterruptedException {
		if (!child.isAlive()) {
			return Optional.empty();
		}
		try {
			return request(record.port(), "/metrics", record.key(), HttpResponse.BodyHandlers.ofString(),
				REQUEST_TIMEOUT.toMillis()).map(Metrics::parse);
		}
		catch (IllegalArgumentException e) {
			return Optional.empty();
		}
	}

	private <T> Optional<T> request(int port, String path, String key, HttpResponse.BodyHandler<T> body,
			long timeoutMillis) throws InterruptedException {
		if (timeoutMillis <= 0) {
			return Optional.empty();
		}
		var builder = HttpRequest.newBuilder(URI.create("http://" + HOST + ":" + port + path)).GET();
		if (key != null) {
			builder.header("Authorization", "Bearer " + key);
		}
		CompletableFuture<HttpResponse<T>> response = http.sendAsync(builder.build(), body);
		try {
			HttpResponse<T> received = response.get(timeoutMillis, TimeUnit.MILLISECONDS);
			return received.statusCode() == 200
				? Optional.ofNullable(received.body()) : Optional.empty();
		}
		catch (ExecutionException | TimeoutException e) {
			return Optional.empty();
		}
		finally {
			response.cancel(true);
		}
	}

	private void writeStatus(Process child, String state, boolean idleStopUnavailable,
			boolean unresponsive) throws InterruptedException {
		try {
			OwnerOnlyFiles.writeAtomically(runDir.resolve(STATUS_FILE_NAME),
				"rssBytes=" + residentBytes(child) + "\nstate=" + state + "\n" +
					IDLE_STOP_UNAVAILABLE + "=" + idleStopUnavailable + "\n" +
					UNRESPONSIVE + "=" + unresponsive + "\n" +
					STATUS_LAUNCHER_TOKEN + "=" + lifetime.launcherToken() + "\n");
		}
		catch (IOException e) {
			log(runDir, "Could not write engine status (" + e.getClass().getSimpleName() + ").");
		}
	}

	private static long residentBytes(Process child) throws InterruptedException {
		if (!child.isAlive()) {
			return 0;
		}
		String pid = Long.toString(child.pid());
		ProcessBuilder builder = WINDOWS
			? new ProcessBuilder("tasklist", "/FI", "PID eq " + pid, "/FO", "CSV", "/NH")
			: new ProcessBuilder("ps", "-o", "rss=", "-p", pid);
		try {
			Process probe = builder.redirectErrorStream(true).start();
			try {
				if (probe.waitFor(2, TimeUnit.SECONDS) && probe.exitValue() == 0 && child.isAlive()) {
					String text = new String(probe.getInputStream().readNBytes(4096), Charset.defaultCharset()).strip();
					if (WINDOWS) {
						var field = Pattern.compile("\"([^\"]*)\"$").matcher(text);
						text = field.find() ? field.group(1).replaceAll("[^0-9]", "") : "";
					}
					return Math.multiplyExact(Long.parseLong(text), 1024);
				}
			}
			finally {
				if (probe.isAlive()) {
					probe.destroyForcibly();
				}
			}
		}
		catch (IOException | NumberFormatException | ArithmeticException e) {
			// Status is best effort on each platform.
		}
		return -1;
	}

	private synchronized void cleanup() {
		if (stopping) {
			return;
		}
		stopping = true;
		try {
			PortFile.delete(portPath);
		}
		catch (IOException e) {
			log(runDir, "Could not remove engine port record (" + e.getClass().getSimpleName() + ").");
		}
		finally {
			stopOwned();
		}
	}

	private synchronized void stopOwned() {
		if (owned == null) {
			return;
		}
		boolean interrupted = false;
		boolean deliberate = owned.isAlive();
		try {
			if (deliberate) {
				owned.destroy();
				try {
					if (!owned.waitFor(10, TimeUnit.SECONDS)) {
						owned.destroyForcibly();
					}
				}
				catch (InterruptedException e) {
					interrupted = true;
					owned.destroyForcibly();
				}
				while (owned.isAlive()) {
					try {
						owned.waitFor();
					}
					catch (InterruptedException e) {
						interrupted = true;
					}
				}
			}
		}
		finally {
			if (ownedIsServer && !owned.isAlive()) {
				log(runDir, "Engine server exited with code " + owned.exitValue() +
					(deliberate ? " after a deliberate stop." : "."));
			}
			owned = null;
			if (interrupted) {
				Thread.currentThread().interrupt();
			}
		}
	}

	private static long remaining(long deadline) {
		return Math.max(0, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
	}

	private static void log(Path dir, String message) {
		try {
			Path file = dir.resolve("launcher.log");
			OwnerOnlyFiles.ensurePrivateFile(file);
			Files.writeString(file, message + "\n", APPEND, NOFOLLOW_LINKS);
		}
		catch (IOException | SecurityException e) {
			System.err.println(message);
		}
	}

	private static final class LaunchFailure extends IOException {
		private final boolean cudaFailure;

		LaunchFailure(String message) {
			this(message, false);
		}

		LaunchFailure(String message, boolean cudaFailure) {
			super(message);
			this.cudaFailure = cudaFailure;
		}
	}
}
