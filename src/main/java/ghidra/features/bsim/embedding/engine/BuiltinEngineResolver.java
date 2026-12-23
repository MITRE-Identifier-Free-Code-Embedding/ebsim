package ghidra.features.bsim.embedding.engine;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

import ghidra.features.bsim.embedding.identity.FingerprintChecker;
import ghidra.features.bsim.embedding.identity.FingerprintManifest;
import ghidra.features.bsim.embedding.identity.FingerprintResult;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;

/** Resolves a portable database address to a live, fingerprint-verified engine. */
public final class BuiltinEngineResolver {
	public record EngineRunOptions(Path folder, DownloadConsent consent) {
		public EngineRunOptions {
			if (folder != null && !folder.isAbsolute()) {
				throw new IllegalArgumentException("The engine folder must be an absolute path.");
			}
			Objects.requireNonNull(consent, "download consent");
		}
	}

	private static final EngineRunOptions DEFAULT_OPTIONS = new EngineRunOptions(null, DownloadConsent.NEVER);
	private static final ThreadLocal<EngineRunOptions> OPTIONS = new ThreadLocal<>();
	private static volatile Supplier<BuiltinEngine> factory;
	private static EngineSettings currentSettings;
	private static EngineCache currentCache;
	private static BuiltinEngine currentEngine;

	private BuiltinEngineResolver() {
	}

	/** Overrides the engine supplier. Passing null removes the override and restores lazy initialization. */
	public static void install(Supplier<BuiltinEngine> engineFactory) {
		factory = engineFactory;
	}

	public static <T> T callWithOptions(EngineRunOptions options, Callable<T> body) throws Exception {
		if (options == null) {
			return body.call();
		}
		EngineRunOptions previous = OPTIONS.get();
		OPTIONS.set(options);
		try {
			return body.call();
		}
		finally {
			if (previous == null) {
				OPTIONS.remove();
			}
			else {
				OPTIONS.set(previous);
			}
		}
	}

	/** On reconnect, reuse a healthy replacement or restart from available artifacts. */
	public static EngineEndpoint resolve(BuiltinAddress address, boolean restart) throws IOException {
		return resolve(address, restart, currentOptions());
	}

	/** Starts the configured default and returns the actual selection, including a CPU fallback. */
	public static EngineEndpoint resolveDefault() throws IOException {
		BuiltinEngine engine = engine();
		return resolve(engine, engine.defaultConfig(), false, currentOptions());
	}

	/** The launcher generation and its fingerprint result. Configuration requires a published match. */
	public record VerifiedEngine(EngineEndpoint endpoint, FingerprintManifest manifest,
			FingerprintResult fingerprint, String fallbackReason) {}

	/** Starts the default engine on a worker thread, reporting each startup phase. */
	public static VerifiedEngine resolveDefault(DownloadConsent consent, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		return startDefault(consent, progress, cancelled, true);
	}

	/** Runs the fingerprint check and returns its verdict for display in the setup guide. */
	public static VerifiedEngine checkDefault(DownloadConsent consent, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		return startDefault(consent, progress, cancelled, false);
	}

	private static VerifiedEngine startDefault(DownloadConsent consent, ProgressListener progress,
			BooleanSupplier cancelled, boolean requirePublished) throws IOException {
		Downloader.checkCancelled(cancelled);
		BuiltinEngine engine = engine();
		EngineConfig preferred = engine.defaultConfig();
		FingerprintManifest manifest = FingerprintManifest.shipped();
		EngineEndpoint endpoint = engine.ensureRunning(preferred, consent, progress, cancelled);
		Downloader.checkCancelled(cancelled);
		progress.fingerprinting();
		FingerprintResult fingerprint = checkFingerprint(endpoint.config().address(), endpoint, manifest,
			requirePublished);
		Downloader.checkCancelled(cancelled);
		String reason = preferred.build().accelerator() == EngineBuild.Accelerator.CUDA &&
			endpoint.config().build().accelerator() == EngineBuild.Accelerator.CPU
				? engine.fallbackReason().orElse("") : "";
		return new VerifiedEngine(endpoint, manifest, fingerprint, reason);
	}

	private static EngineRunOptions currentOptions() {
		EngineRunOptions options = OPTIONS.get();
		return options == null ? DEFAULT_OPTIONS : options;
	}

	/** Keeps the caller's folder available if a provider outlives the thread's options. */
	public static ModelServerEmbeddingProvider.Reconnect reconnect(BuiltinAddress address) {
		EngineRunOptions options = OPTIONS.get();
		var restartOptions = options == null ? DEFAULT_OPTIONS :
			new EngineRunOptions(options.folder(), DownloadConsent.NEVER);
		return () -> {
			EngineEndpoint endpoint = resolve(address, true, restartOptions);
			return new ModelServerEmbeddingProvider.Reconnect.Target(endpoint.baseUri().toString(), authFor(endpoint));
		};
	}

	private static EngineEndpoint resolve(BuiltinAddress address, boolean restart, EngineRunOptions options)
			throws IOException {
		BuiltinEngine engine = engine();
		return resolve(engine, engine.configFor(address.quant(), address.contextTokens()), restart, options);
	}

	private static EngineEndpoint resolve(BuiltinEngine engine, EngineConfig config, boolean restart,
			EngineRunOptions options) throws IOException {
		FingerprintManifest manifest = FingerprintManifest.shipped();
		EngineEndpoint endpoint = engine.ensureRunning(config, options.folder(),
			restart ? DownloadConsent.NEVER : options.consent(), (file, done, total) -> {},
			Thread.currentThread()::isInterrupted);
		checkFingerprint(endpoint.config().address(), endpoint, manifest, true);
		return endpoint;
	}

	/** Finds a published endpoint for cache reporting without making a request. */
	public static Optional<EngineEndpoint> published(BuiltinAddress address) throws IOException {
		return engine().existing(address, false);
	}

	/** Public status fields, without the endpoint URL, key or launcher token. */
	public record EngineStatus(String state, String device, String build, String modelFile) {}

	/** Describes the local publication and pinned model without contacting or starting an engine. */
	public static EngineStatus status(BuiltinAddress address) throws IOException {
		BuiltinEngine engine = engine();
		Optional<EngineEndpoint> published = engine.existing(address, false);
		if (published.isPresent()) {
			EngineEndpoint endpoint = published.get();
			EngineConfig config = endpoint.config();
			return new EngineStatus("running", endpoint.device(), config.build().id(), config.model().name());
		}
		String model = engine.modelFile(address).map(ManifestFile::name).orElse(null);
		return new EngineStatus("stopped", null, null, model);
	}

	/** Checks a running engine for hover without starting or replacing a launcher. */
	public static EngineEndpoint running(BuiltinAddress address) throws IOException {
		var endpoint = engine().existing(address, true).orElseThrow(NotRunningException::new);
		checkFingerprint(address, endpoint, FingerprintManifest.shipped(), true);
		return endpoint;
	}

	public static final class NotRunningException extends IOException {
		public NotRunningException() {
			super("The built-in engine is not running. Use Configure Database or run a function search to start it.");
		}
	}

	/** A running engine could not be verified. */
	public static final class FingerprintCheckException extends IOException {
		private FingerprintCheckException(String message) {
			super(message);
		}
	}

	private static BuiltinEngine engine() throws IOException {
		try {
			Supplier<BuiltinEngine> override = factory;
			return override == null ? defaultEngine() : override.get();
		}
		catch (UncheckedIOException e) {
			throw e.getCause();
		}
	}

	private static FingerprintResult checkFingerprint(BuiltinAddress address, EngineEndpoint endpoint,
			FingerprintManifest manifest, boolean requirePublished) throws IOException {
		var provider = ModelServerEmbeddingProvider.forBuiltin(address, endpoint, manifest.dimension());
		var result = FingerprintChecker.checkCached(provider, manifest, null);
		if (requirePublished && result.verdict() != Verdict.PUBLISHED) {
			String detail = provider.redact(result.detail());
			String message = result.verdict() == Verdict.CHECK_FAILED ? detail :
				"The built-in engine did not pass the model fingerprint check: " + detail;
			throw new FingerprintCheckException(BuiltinEngine.withLauncherLog(message, endpoint.runDir()));
		}
		return result;
	}

	public static ServerAuth authFor(EngineEndpoint endpoint) {
		return ServerAuth.engineKey(endpoint.key(), endpoint.livenessCheck());
	}

	static HttpClient downloadClient() {
		// Artifact requests carry no credentials. Keep this client separate from engine traffic.
		return HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();
	}

	private static synchronized BuiltinEngine defaultEngine() throws IOException {
		EngineIsolation isolation = EngineIsolation.resolve();
		EngineSettings settings = EngineSettings.load(isolation);
		EngineCache cache = new EngineCache(settings.cacheFolder(isolation));
		if (!settings.equals(currentSettings) || !cache.equals(currentCache)) {
			currentEngine = currentEngine == null
				? new BuiltinEngine(settings, cache, EngineManifest.shipped(), Platform.current(),
					NvidiaDriver.Probe.system(), Clock.systemUTC(), EngineProcess::spawnLauncher,
					downloadClient())
				: currentEngine.withSettings(settings, cache);
			currentSettings = settings;
			currentCache = cache;
		}
		return currentEngine;
	}
}
