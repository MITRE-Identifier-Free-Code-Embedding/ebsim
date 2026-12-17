package ghidra.features.bsim.embedding.engine;

import static ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator.CPU;
import static ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator.CUDA;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.io.StringReader;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import javax.swing.SwingUtilities;

import ghidra.features.bsim.embedding.engine.launcher.AliveLock;
import ghidra.features.bsim.embedding.engine.launcher.EngineLauncher;
import ghidra.features.bsim.embedding.engine.launcher.LaunchSpec;
import ghidra.features.bsim.embedding.engine.launcher.PortFile;

/** Selects, starts and shares the built-in model server for a client session. */
public final class BuiltinEngine {
	private static final Duration HEALTH_TIMEOUT = Duration.ofSeconds(2);
	private static final Duration OLD_LAUNCHER_TIMEOUT = EngineDefaults.START_TIMEOUT;
	private static final Duration LAUNCH_TIMEOUT = EngineDefaults.START_TIMEOUT.plusSeconds(10);
	static final Duration START_LOCK_TIMEOUT = OLD_LAUNCHER_TIMEOUT.plus(LAUNCH_TIMEOUT);
	private static final long WAIT_MILLIS = 500;
	private static final int MAX_START_ATTEMPTS = 3;
	private static final int MAX_STATUS_BYTES = 4096;
	private static final Pattern CHILD_EXIT = Pattern.compile(
		"(?m)^Engine server exited (?:before readiness )?with code (-?[0-9]+)\\.");
	private static final Pattern BIND_FAILURE = Pattern.compile(
		"(?m)^Engine server could not bind after ([123]) attempts on 127\\.0\\.0\\.1\\.");

	// Health is credential-free and must stay on loopback regardless of mirror client settings.
	private static final HttpClient HEALTH_CLIENT = HttpClient.newBuilder()
		.proxy(ProxySelector.of(null)).connectTimeout(HEALTH_TIMEOUT).build();

	private final EngineSettings settings;
	private final EngineCache cache;
	private final EngineManifest manifest;
	private final Platform platform;
	private final NvidiaDriver.Probe nvidia;
	private final Clock clock;
	private final LauncherSpawner spawner;
	private final EngineFiles files;
	private final HttpClient http;
	private final LongSupplier nanoTime;
	private final Session session;

	private volatile EngineBuild preferredBuild;

	private static final class Session {
		private volatile String fallbackReason;

		synchronized void remember(CudaStartupFailure error) {
			if (fallbackReason == null) {
				fallbackReason = "CUDA startup failed. New starts in this session use CPU. " + error.getMessage();
			}
		}
	}

	public BuiltinEngine(EngineSettings settings, EngineCache cache, EngineManifest manifest,
			Platform platform, NvidiaDriver.Probe nvidia, Clock clock, LauncherSpawner spawner,
			HttpClient http) {
		this(settings, cache, manifest, platform, nvidia, clock, spawner, http, System::nanoTime);
	}

	BuiltinEngine(EngineSettings settings, EngineCache cache, EngineManifest manifest,
			Platform platform, NvidiaDriver.Probe nvidia, Clock clock, LauncherSpawner spawner,
			HttpClient http, LongSupplier nanoTime) {
		this(settings, cache, manifest, platform, nvidia, clock, spawner, http, nanoTime, new Session());
	}

	private BuiltinEngine(EngineSettings settings, EngineCache cache, EngineManifest manifest,
			Platform platform, NvidiaDriver.Probe nvidia, Clock clock, LauncherSpawner spawner,
			HttpClient http, LongSupplier nanoTime, Session session) {
		this.settings = settings;
		this.cache = cache;
		this.manifest = manifest;
		this.platform = platform;
		this.nvidia = nvidia;
		this.clock = clock;
		this.spawner = spawner;
		this.http = http;
		this.nanoTime = nanoTime;
		this.session = session;
		files = new EngineFiles(settings, cache, manifest, http);
	}

	BuiltinEngine withSettings(EngineSettings updated, EngineCache updatedCache) {
		var engine = new BuiltinEngine(updated, updatedCache, manifest,
			platform, nvidia, clock, spawner, http, nanoTime, session);
		if (updated.forceCpu() == settings.forceCpu()) {
			engine.preferredBuild = preferredBuild;
		}
		return engine;
	}

	/** Selects the session's build and resolves a null quant using the current settings. */
	public EngineConfig configFor(String quant, int contextTokens) throws IOException {
		requireWorkerThread();
		if (!EngineDefaults.CONTEXT_CHOICES.contains(contextTokens)) {
			throw new IOException("Unsupported built-in engine context: " + contextTokens);
		}
		EngineBuild build = preferredBuild;
		if (build == null) {
			boolean canUseCuda = platform.arch().equals("x64") &&
				(platform.os().equals("linux") || platform.os().equals("windows"));
			EngineBuild selected = BuildSelector.select(platform, settings.forceCpu(),
				!settings.forceCpu() && canUseCuda && NvidiaDriver.present(nvidia), manifest);
			synchronized (this) {
				if (preferredBuild == null) {
					preferredBuild = selected;
				}
				build = preferredBuild;
			}
		}
		return config(build, quant, contextTokens, EngineDefaults.FLAGS_VERSION);
	}

	EngineConfig defaultConfig() throws IOException {
		return configFor(settings.modelQuant(), settings.contextTokens());
	}

	Optional<ManifestFile> modelFile(BuiltinAddress address) {
		return manifest.modelFile(address.quant());
	}

	private EngineConfig config(EngineBuild build, String quant, int context, int flags)
			throws IOException {
		String selected = quant == null ? settings.resolvedModelQuant(build) : quant;
		ManifestFile model = manifest.modelFile(selected)
			.orElseThrow(() -> new IOException("No pinned model file for quant " + selected));
		return new EngineConfig(manifest.llamaCppTag(), build, model, context, flags, quant == null);
	}

	public Optional<String> fallbackReason() {
		return Optional.ofNullable(session.fallbackReason);
	}

	/** Locates an existing local generation, including the CPU configuration shared after fallback. */
	Optional<EngineEndpoint> existing(BuiltinAddress address, boolean checkHealth) throws IOException {
		EngineBuild build = BuildSelector.select(platform, settings.forceCpu(), true, manifest);
		EngineConfig preferred = config(build, address.quant(), address.contextTokens(), EngineDefaults.FLAGS_VERSION);
		Optional<EngineEndpoint> endpoint = existing(preferred, checkHealth);
		if (endpoint.isEmpty() && build.accelerator() == CUDA) {
			EngineBuild cpu = BuildSelector.cpuFallback(build, manifest);
			return existing(config(cpu, address.quant(), address.contextTokens(), EngineDefaults.FLAGS_VERSION),
				checkHealth);
		}
		return endpoint;
	}

	private Optional<EngineEndpoint> existing(EngineConfig config, boolean checkHealth) {
		if (checkHealth) {
			return running(config);
		}
		Path dir = runDir(config);
		return liveRecord(dir, config).map(record -> endpoint(dir, config, record));
	}

	/** Returns a healthy engine for this exact configuration, without downloading or starting. */
	public Optional<EngineEndpoint> running(EngineConfig config) {
		try {
			return healthyRecord(runDir(config), config)
				.map(record -> endpoint(runDir(config), config, record));
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			return Optional.empty();
		}
	}

	public record LauncherStatus(boolean idleStopUnavailable, boolean unresponsive) {
		private static final LauncherStatus CLEAR = new LauncherStatus(false, false);
	}

	/** Reads status only for the matching live generation, even while health is unavailable. */
	public Optional<LauncherStatus> status(EngineConfig config) {
		Path dir = runDir(config);
		return liveRecord(dir, config).flatMap(record -> {
			LauncherStatus status = readStatus(dir, record);
			return liveRecord(dir, config).filter(record::equals).map(current -> status);
		});
	}

	public EngineEndpoint ensureRunning(EngineConfig config, DownloadConsent consent,
			ProgressListener progress, BooleanSupplier cancelled) throws IOException {
		return ensureRunning(config, null, consent, progress, cancelled);
	}

	EngineEndpoint ensureRunning(EngineConfig config, Path folder, DownloadConsent consent,
			ProgressListener progress, BooleanSupplier cancelled) throws IOException {
		requireWorkerThread();
		EngineFiles acquisition = files;
		if (folder != null && !folder.equals(settings.localFolder())) {
			var overridden = new EngineSettings(settings.baseUrl(), folder, settings.cacheFolderOverride(),
				settings.modelQuant(), settings.forceCpu(), settings.idleMinutes(), settings.contextTokens());
			acquisition = new EngineFiles(overridden, cache, manifest, http);
		}
		try {
			try {
				return ensure(config, acquisition, consent, progress, cancelled);
			}
			catch (CudaStartupFailure e) {
				session.remember(e);
			}
			var ready = ready(runDir(config), config);
			if (ready.isPresent()) {
				return ready.get();
			}
			EngineBuild cpu = BuildSelector.cpuFallback(config.build(), manifest);
			String quant = config.usesDefaultQuant() ? null : config.model().quant();
			return ensure(config(cpu, quant, config.contextTokens(), config.flagsVersion()),
				acquisition, consent, progress, cancelled);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new CancellationException("Built-in engine startup interrupted.");
		}
	}

	private EngineEndpoint ensure(EngineConfig config, EngineFiles acquisition, DownloadConsent consent,
			ProgressListener progress, BooleanSupplier cancelled) throws IOException, InterruptedException {
		Downloader.checkCancelled(cancelled);
		Path dir = runDir(config);
		Optional<EngineEndpoint> ready = ready(dir, config);
		if (ready.isPresent()) {
			return ready.get();
		}
		checkCudaFallback(config);

		ManifestFile model = config.model();
		if (!config.tag().equals(manifest.llamaCppTag()) ||
				manifest.modelFile(model.quant()).filter(model::equals).isEmpty()) {
			throw new IOException("The engine configuration does not use the pinned artifacts.");
		}
		var approval = new EngineFiles.Approval(consent, cancelled);
		try (var pending = new PendingStart()) {
			try {
				for (int attempt = 0; attempt < MAX_START_ATTEMPTS; attempt++) {
					var existing = approval.run(() -> acquisition.withStartArtifacts(model.quant(),
						cancelled, () -> prepareAndStart(dir, config, acquisition, approval, progress,
							cancelled, pending)));
					if (existing != null) {
						return existing;
					}
					if (pending.launcher != null) {
						return awaitPublication(dir, config, cancelled, pending);
					}
					// A competing client owns the marker. Its launcher can finish while we
					// wait without holding either artifact lock.
					do {
						Downloader.checkCancelled(cancelled);
						ready = ready(dir, config);
						if (ready.isPresent()) {
							return ready.get();
						}
						checkCudaFallback(config);
						if (StartLock.state(dir, clock) != StartLock.State.HELD) {
							break;
						}
						if (expired(pending.lockDeadline)) {
							throw new IOException("Timed out waiting for the built-in engine start lock.");
						}
						Thread.sleep(WAIT_MILLIS);
					} while (true);
				}
				throw new IOException("Could not acquire the built-in engine start lock.");
			}
			catch (CudaStartupFailure e) {
				session.remember(e);
				throw e;
			}
			catch (CancellationException | InterruptedException e) {
				pending.cancel(dir, e);
				throw e;
			}
			catch (IOException | RuntimeException e) {
				if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
					pending.cancel(dir, e);
				}
				throw e;
			}
		}
	}

	private EngineEndpoint prepareAndStart(Path dir, EngineConfig config, EngineFiles acquisition,
			EngineFiles.Approval approval, ProgressListener progress, BooleanSupplier cancelled,
			PendingStart pending)
			throws IOException, InterruptedException {
		Optional<EngineEndpoint> ready = ready(dir, config);
		if (ready.isPresent()) {
			return ready.get();
		}
		checkCudaFallback(config);
		if (pending.artifacts == null || !acquisition.isCurrent(config, pending.artifacts)) {
			try (var download = new EngineStatus.Download(cache, config, progress)) {
				pending.artifacts = acquisition.prepareForStart(config, approval, download, cancelled);
			}
		}
		if (pending.lockDeadline == null) {
			progress.starting();
			pending.lockDeadline = deadline(START_LOCK_TIMEOUT);
		}
		Downloader.checkCancelled(cancelled);
		var claimed = StartLock.tryAcquire(dir, clock);
		if (claimed.isEmpty()) {
			return null;
		}
		pending.marker = claimed.get();
		return startWhileLocked(dir, config, pending.artifacts, progress, cancelled, pending);
	}

	private static final class PendingStart implements AutoCloseable {
		private Long lockDeadline;
		private EngineFiles.Prepared artifacts;
		private StartLock marker;
		private Process launcher;
		private long launchDeadline;

		void cancel(Path dir, Exception failure) {
			if (launcher == null) {
				return;
			}
			boolean interrupted = Thread.interrupted();
			try {
				EngineProcess.stopStartingLauncher(launcher, dir);
			}
			catch (IOException | InterruptedException | RuntimeException e) {
				failure.addSuppressed(e);
				interrupted |= e instanceof InterruptedException;
			}
			finally {
				if (interrupted) {
					Thread.currentThread().interrupt();
				}
			}
		}

		@Override
		public void close() {
			boolean interrupted = Thread.interrupted();
			try {
				if (launcher != null) {
					try {
						launcher.getOutputStream().close();
					}
					catch (IOException | RuntimeException e) {
						warnCleanup("close the launcher command pipe", e);
					}
				}
				if (marker != null) {
					try {
						marker.close();
					}
					catch (IOException | RuntimeException e) {
						warnCleanup("release the engine start marker", e);
					}
				}
			}
			finally {
				if (interrupted) {
					Thread.currentThread().interrupt();
				}
			}
		}

		private static void warnCleanup(String action, Exception e) {
			System.getLogger(BuiltinEngine.class.getName()).log(System.Logger.Level.WARNING,
				"Could not " + action + " (" + e.getClass().getSimpleName() + ").");
		}
	}

	private EngineEndpoint startWhileLocked(Path dir, EngineConfig config,
			EngineFiles.Prepared artifacts, ProgressListener progress, BooleanSupplier cancelled,
			PendingStart pending)
			throws IOException, InterruptedException {
		long oldDeadline = deadline(OLD_LAUNCHER_TIMEOUT);
		while (true) {
			Downloader.checkCancelled(cancelled);
			// Snapshot liveness before checking readiness. A stop in progress can have no port
			// record yet still own the folder. Its lifetime lock must be released before spawn.
			var liveness = AliveLock.liveness(dir);
			Optional<EngineEndpoint> ready = ready(dir, config);
			if (ready.isPresent()) {
				return ready.get();
			}
			checkCudaFallback(config);
			if (liveness == AliveLock.Liveness.ABSENT) {
				break;
			}
			if (status(config).filter(LauncherStatus::unresponsive).isPresent()) {
				throw new IOException(withLauncherLog("The built-in engine is unresponsive. If it does not recover, " +
					"stop the model server for this run folder and retry.", dir));
			}
			if (expired(oldDeadline)) {
				throw new IOException(liveness == AliveLock.Liveness.BUSY
					? "Could not verify whether the existing built-in engine launcher released its run folder."
					: "The existing built-in engine launcher still holds its run folder.");
			}
			Thread.sleep(WAIT_MILLIS);
		}

		Path modelPath = artifacts.model().pathForLaunch();
		EngineBuild build = config.build();
		boolean cpuOnly = build.accelerator() == CPU && build.os().equals("macos") &&
			build.arch().equals("arm64");
		String executable = EngineFiles.executable(build);
		LaunchSpec spec = new LaunchSpec(List.of(artifacts.folder().resolve(executable).toAbsolutePath().toString()),
			modelPath.toAbsolutePath(), config.contextTokens(), EngineDefaults.BATCH, EngineDefaults.UBATCH,
			EngineDefaults.FLASH_ATTN, cpuOnly, EngineDefaults.MODEL_ALIAS, settings.idleMinutes() * 60,
			dir, config.model().sha256(), build.id(), files.partFolders(build).stream()
				.map(Path::toAbsolutePath).toList(), build.accelerator() == CUDA);
		Downloader.checkCancelled(cancelled);
		pending.marker.renew(clock);
		spec.write(dir.resolve(LaunchSpec.FILE_NAME));
		Downloader.checkCancelled(cancelled);
		try {
			pending.launcher = spawner.spawn(dir);
		}
		catch (IOException e) {
			throw new IOException("Could not start the built-in engine launcher (" +
				e.getClass().getSimpleName() + ").", e);
		}
		progress.launcherStarted(pending.launcher, dir);

		pending.launchDeadline = deadline(LAUNCH_TIMEOUT);
		while (AliveLock.liveness(dir) != AliveLock.Liveness.PRESENT) {
			checkStartingLauncher(dir, config, cancelled, pending);
			pending.launcher.waitFor(WAIT_MILLIS, TimeUnit.MILLISECONDS);
		}
		return null;
	}

	private EngineEndpoint awaitPublication(Path dir, EngineConfig config, BooleanSupplier cancelled,
			PendingStart pending) throws IOException, InterruptedException {
		while (true) {
			checkStartingLauncher(dir, config, cancelled, pending);
			Optional<EngineEndpoint> ready = ready(dir, config);
			if (ready.isPresent()) {
				return ready.get();
			}
			pending.launcher.waitFor(WAIT_MILLIS, TimeUnit.MILLISECONDS);
		}
	}

	private void checkStartingLauncher(Path dir, EngineConfig config, BooleanSupplier cancelled,
			PendingStart pending) throws IOException {
		Downloader.checkCancelled(cancelled);
		if (!pending.launcher.isAlive()) {
			throw launchFailure(dir, config, pending.launcher.exitValue());
		}
		if (expired(pending.launchDeadline)) {
			throw new IOException(withLauncherLog("Timed out waiting for the built-in engine to start.", dir));
		}
	}

	private Optional<EngineEndpoint> ready(Path dir, EngineConfig config)
			throws InterruptedException {
		return healthyRecord(dir, config).map(value -> endpoint(dir, config, value));
	}

	private Optional<PortFile.Record> healthyRecord(Path dir, EngineConfig config) throws InterruptedException {
		var live = liveRecord(dir, config);
		if (live.isEmpty()) {
			return Optional.empty();
		}
		var record = live.get();
		return healthResponds(endpoint(dir, config, record).baseUri())
				? liveRecord(dir, config).filter(record::equals) : Optional.empty();
	}

	static boolean healthResponds(URI baseUri) throws InterruptedException {
		var request = HttpRequest.newBuilder(baseUri.resolve("/health")).GET().build();
		var response = HEALTH_CLIENT.sendAsync(request, HttpResponse.BodyHandlers.discarding());
		try {
			return response.get(HEALTH_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS).statusCode() == 200;
		}
		catch (ExecutionException | TimeoutException e) {
			return false;
		}
		finally {
			response.cancel(true);
		}
	}

	private static Optional<PortFile.Record> liveRecord(Path dir, EngineConfig config) {
		// readLive checks the external lifetime lock and launcher token before returning a port.
		return PortFile.readLive(dir.resolve(PortFile.FILE_NAME)).filter(record ->
			record.matchesArtifacts(config.model().name(), config.model().sha256(), config.build().id()));
	}

	private static LauncherStatus readStatus(Path dir, PortFile.Record record) {
		Properties props = readStatusProperties(dir);
		if (record.launcherToken().equals(props.getProperty(EngineLauncher.STATUS_LAUNCHER_TOKEN))) {
			return new LauncherStatus(
				Boolean.parseBoolean(props.getProperty(EngineLauncher.IDLE_STOP_UNAVAILABLE)),
				Boolean.parseBoolean(props.getProperty(EngineLauncher.UNRESPONSIVE)));
		}
		return LauncherStatus.CLEAR;
	}

	static Properties readStatusProperties(Path dir) {
		Path path = dir.resolve(EngineLauncher.STATUS_FILE_NAME);
		if (!Files.isRegularFile(path, NOFOLLOW_LINKS)) {
			return new Properties();
		}
		try (var in = Files.newInputStream(path, NOFOLLOW_LINKS)) {
			byte[] data = in.readNBytes(MAX_STATUS_BYTES + 1);
			if (data.length <= MAX_STATUS_BYTES) {
				var props = new Properties();
				props.load(new StringReader(new String(data, StandardCharsets.UTF_8)));
				return props;
			}
		}
		catch (IOException | IllegalArgumentException | SecurityException e) {
			// Status is advisory. An absent or malformed record conveys no flags.
		}
		return new Properties();
	}

	private void checkCudaFallback(EngineConfig config) throws CudaStartupFailure {
		if (config.build().accelerator() == CUDA && session.fallbackReason != null) {
			throw new CudaStartupFailure(session.fallbackReason);
		}
	}

	private static IOException launchFailure(Path dir, EngineConfig config, int exitCode) {
		boolean cudaFailure = config.build().accelerator() == CUDA && exitCode == EngineLauncher.CUDA_STARTUP_EXIT;
		String detail = "";
		try (var in = Files.newInputStream(dir.resolve("launcher.log"), NOFOLLOW_LINKS)) {
			// Extract only launcher-generated facts. Never include process output in diagnostics.
			String log = new String(in.readNBytes(8192), StandardCharsets.UTF_8);
			var bind = BIND_FAILURE.matcher(log);
			var child = CHILD_EXIT.matcher(log);
			if (bind.find()) {
				detail = "The server could not bind its loopback port after " + bind.group(1) + " attempts. ";
			}
			else if (child.find()) {
				detail = "The engine server exited with code " + child.group(1) + ". ";
			}
			else if (log.lines().anyMatch(EngineLauncher.READINESS_TIMEOUT::equals)) {
				detail = "The engine server timed out before readiness. ";
			}
			if (cudaFailure) {
				for (String reason : List.of(EngineLauncher.CUDA_NO_DEVICE,
						EngineLauncher.CUDA_MEMORY_FAILURE, EngineLauncher.CUDA_RUNTIME_FAILURE)) {
					if (log.contains(reason)) {
						detail += reason + " ";
						break;
					}
				}
			}
		}
		catch (IOException | SecurityException e) {
			// An unreadable log still leaves the launcher's own exit status.
		}
		String message = withLauncherLog(
			detail + "The built-in engine launcher exited with code " + exitCode + ".", dir);
		return cudaFailure ? new CudaStartupFailure(message) : new IOException(message);
	}

	/** For failures with a known launcher. The log may have been removed since it ran. */
	static String withLauncherLog(String message, Path runDir) {
		Path log = runDir.resolve("launcher.log");
		return Files.isRegularFile(log, NOFOLLOW_LINKS) ? message + " Launcher log: " + log : message;
	}

	private static EngineEndpoint endpoint(Path dir, EngineConfig config, PortFile.Record record) {
		return new EngineEndpoint(URI.create("http://127.0.0.1:" + record.port()), record.key(),
			record.device(), config, dir, record.launcherToken());
	}

	private Path runDir(EngineConfig config) {
		return cache.runDir(config.key()).toAbsolutePath().normalize();
	}

	private long deadline(Duration timeout) {
		return nanoTime.getAsLong() + timeout.toNanos();
	}

	private boolean expired(long deadline) {
		return nanoTime.getAsLong() - deadline >= 0;
	}

	private static void requireWorkerThread() {
		if (SwingUtilities.isEventDispatchThread()) {
			throw new IllegalStateException("Built-in engine selection and startup must run off the Swing event dispatch thread.");
		}
	}

	private static final class CudaStartupFailure extends IOException {
		CudaStartupFailure(String message) {
			super(message);
		}
	}
}
