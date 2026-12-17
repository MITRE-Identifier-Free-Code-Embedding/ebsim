package ghidra.features.bsim.embedding.engine;

import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;

import com.google.gson.Gson;

import ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator;
import ghidra.features.bsim.embedding.engine.launcher.ServerLaunch;
import ghidra.features.bsim.embedding.identity.FingerprintManifest;

/** Standalone entry point for serving the embedding model in the foreground. */
public final class EngineCli {
	private static final String ALIAS = EngineDefaults.MODEL_ALIAS;
	private static final String READY_PREFIX = "EBSIM_READY ";
	private static final Gson JSON = new Gson();
	private static final int MAX_AUTO_ATTEMPTS = 3;
	private static final String MODULE_HOME_PROPERTY = "ebsim.serve.home";
	private static final String DEBUG_PROPERTY = "ebsim.serve.debug";
	private static final String USAGE = """
		Usage: serve-embedding-model [--host ADDR] [--port N|auto] [--api-key KEY|generate|env:NAME]
		       [--quant Q8_0|F16] [--cpu] [--context N] [--folder PATH] [--allow-download]
		       [--cache PATH] [--llama-server PATH] [--model PATH] [--print-only] [--require-cuda]
		--require-cuda requires a pinned Linux x64 CUDA build for the remote GPU kit and disables CPU fallback.
		""";

	private EngineCli() {}

	public static void main(String[] args) {
		EngineLog.useStandalone();
		int status = execute(args);
		if (status != 0) {
			System.exit(status);
		}
	}

	private static int execute(String[] args) {
		ServeOptions options;
		try {
			options = parse(args);
		}
		catch (IllegalArgumentException e) {
			System.err.println(e.getMessage());
			System.err.print(USAGE);
			return 2;
		}
		catch (RuntimeException e) {
			reportUnexpected(System.err, "Could not parse the serve options", e);
			return 1;
		}
		if (options == null) {
			System.out.print(USAGE);
			return 0;
		}

		String key = null;
		try {
			Map<String, String> env = System.getenv();
			key = options.key().suppliedValue(env);
			var platform = Platform.current();
			EngineManifest manifest = hasTwoOverrides(options) ? null : loadManifest(moduleHome());
			return run(options, System.out, System.err, env, manifest,
				EngineSettings.load(), platform, NvidiaDriver.Probe.system(), new ForegroundServer(),
				EngineFiles::checkCacheAncestors);
		}
		catch (IOException e) {
			printDiagnostic(System.err, "Could not load the embedding engine configuration: " + e.getMessage(), key);
			return 1;
		}
		catch (RuntimeException e) {
			reportUnexpected(System.err, "Could not load the embedding engine configuration", e);
			return 1;
		}
	}

	private static Path moduleHome() throws IOException {
		String home = System.getProperty(MODULE_HOME_PROPERTY);
		try {
			return home == null || home.isEmpty() ? null : Path.of(home);
		}
		catch (InvalidPathException e) {
			throw new IOException("Invalid EBSim module path.", e);
		}
	}

	static EngineManifest loadManifest(Path moduleRoot) throws IOException {
		String override = System.getProperty(FingerprintManifest.MANIFEST_PROPERTY);
		Path path;
		try {
			if (override != null && !override.isEmpty()) {
				path = Path.of(override);
			}
			else {
				if (moduleRoot == null || !moduleRoot.isAbsolute()) {
					throw new IOException("The EBSim module path must be absolute.");
				}
				path = moduleRoot.resolve("data/fingerprint/manifest.json");
			}
		}
		catch (InvalidPathException e) {
			throw new IOException("Invalid fingerprint manifest path.", e);
		}
		String text;
		try {
			text = Files.readString(path);
		}
		catch (IOException e) {
			throw new IOException("Could not read the fingerprint manifest (" +
				e.getClass().getSimpleName() + "): " + path, e);
		}
		return EngineManifest.parseShipped(text);
	}

	static int run(String[] args, PrintStream out, PrintStream err, Map<String, String> env,
			EngineManifest manifest, EngineSettings settings, Platform platform, NvidiaDriver.Probe nvidia,
			ForegroundServer server, EngineFiles.CacheAncestry ancestry) {
		try {
			ServeOptions options = parse(args);
			if (options == null) {
				out.print(USAGE);
				return 0;
			}
			return run(options, out, err, env, manifest, settings, platform, nvidia, server, ancestry);
		}
		catch (IllegalArgumentException e) {
			err.println(e.getMessage());
			err.print(USAGE);
			return 2;
		}
	}

	private static ServeOptions parse(String[] args) {
		if (args.length == 2 && args[0].equals("serve") && args[1].equals("--help")) {
			return null;
		}
		if (args.length == 0 || !args[0].equals("serve")) {
			throw new IllegalArgumentException("Expected the serve command.");
		}
		ServeOptions options = ServeOptions.parse(Arrays.copyOfRange(args, 1, args.length));
		if (options.cache() != null && EngineIsolation.enabled()) {
			throw new IllegalArgumentException(
				"--cache cannot be used with engine isolation. Set ebsim.engine.cacheDir instead.");
		}
		return options;
	}

	private static boolean hasTwoOverrides(ServeOptions options) {
		return options.llamaServer() != null && options.model() != null;
	}

	private static int run(ServeOptions options, PrintStream out, PrintStream err, Map<String, String> env,
			EngineManifest manifest, EngineSettings settings, Platform platform, NvidiaDriver.Probe nvidia,
			ForegroundServer server, EngineFiles.CacheAncestry ancestry) {
		String key;
		try {
			key = options.requireCuda() ? options.key().resolveCudaKit(env) :
				options.printOnly() ? null : options.key().resolve(env);
		}
		catch (IllegalArgumentException e) {
			err.println(e.getMessage());
			return 2;
		}
		String diagnosticKey = options.printOnly() ? options.key().suppliedValue(env) : key;
		var hook = new Thread(() -> {
			try {
				server.close();
			}
			catch (ForegroundServer.StopFailure e) {
				printDiagnostic(err, e.getMessage(), diagnosticKey);
			}
		}, "ebsim-foreground-shutdown");
		Runtime.getRuntime().addShutdownHook(hook);
		try (server) {
			var isolated = EngineIsolation.resolve();
			Path cache = options.cache() == null ? settings.cacheFolder(isolated) : options.cache();
			if (options.requireCuda()) {
				if (!(platform.os().equals("linux") && platform.arch().equals("x64"))) {
					throw new IOException("The remote GPU kit requires a pinned CUDA build on Linux x64.");
				}
				cache = EngineFiles.resolveKitCache(cache, ancestry);
			}
			var invocationSettings = new EngineSettings(settings.baseUrl(),
				options.folder() == null ? settings.localFolder() : options.folder(), cache,
				settings.modelQuant(), settings.forceCpu(), settings.idleMinutes(), settings.contextTokens());
			var address = InetAddress.getByName(options.host());
			var binding = options.printOnly() ?
				ForegroundServer.describeBinding(address, options.port() == 0 ? ServeOptions.DEFAULT_PORT : options.port()) :
				server.bind(address, options.port());
			if (!address.isLoopbackAddress() && !options.key().requested()) {
				err.println("Warning: the server binds outside loopback without an API key.");
			}
			if (options.key().generated() && !options.printOnly()) {
				Path tempRoot = isolated == null ? Path.of(System.getProperty("java.io.tmpdir")) :
					Files.createDirectories(isolated.cacheDir());
				Path file = server.createKeyFile(tempRoot, key);
				err.println("API key file: " + file);
			}
			try (var client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build()) {
				var files = new EngineFiles(invocationSettings, new EngineCache(cache), manifest, client);
				return serve(options, out, err, platform, nvidia, manifest, files, server, address, binding,
					key, ancestry);
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			reportSuppressedStopFailure(err, e, diagnosticKey);
			return 1;
		}
		catch (CancellationException e) {
			reportSuppressedStopFailure(err, e, diagnosticKey);
			return 1;
		}
		catch (IOException | ForegroundServer.StopFailure e) {
			String diagnostic = e.getMessage();
			printDiagnostic(err, diagnostic == null || diagnostic.isBlank() ?
				"Could not start the embedding server." : diagnostic, diagnosticKey);
			return 1;
		}
		catch (RuntimeException e) {
			reportUnexpected(err, "Could not start the embedding server", e);
			return 1;
		}
		finally {
			try {
				Runtime.getRuntime().removeShutdownHook(hook);
			}
			catch (IllegalStateException e) {
				// JVM shutdown already owns the hook.
			}
		}
	}

	private static void reportSuppressedStopFailure(PrintStream err, Exception failure, String key) {
		// Closing the foreground server attaches a failed stop to the original cancellation.
		for (Throwable suppressed : failure.getSuppressed()) {
			if (suppressed instanceof ForegroundServer.StopFailure e) {
				printDiagnostic(err, e.getMessage(), key);
			}
		}
	}

	private static void printDiagnostic(PrintStream err, String diagnostic, String key) {
		String safe = key == null || key.isEmpty() ? diagnostic : diagnostic.replace(key, "[redacted]");
		err.println(safe.replaceAll("[\\p{Cntrl}\\p{Zl}\\p{Zp}]", " "));
	}

	private static void reportUnexpected(PrintStream err, String summary, RuntimeException failure) {
		err.println(summary + " (" + failure.getClass().getSimpleName() + ").");
		if (Boolean.getBoolean(DEBUG_PROPERTY)) {
			// Exception messages and causes can include inputs. Print only the stack frames.
			for (StackTraceElement frame : failure.getStackTrace()) {
				err.println("\tat " + frame);
			}
		}
	}

	private static int serve(ServeOptions options, PrintStream out, PrintStream err,
			Platform platform, NvidiaDriver.Probe nvidia, EngineManifest manifest, EngineFiles files,
			ForegroundServer server, InetAddress address, ForegroundServer.Binding initial, String key,
			EngineFiles.CacheAncestry ancestry)
			throws IOException, InterruptedException {
		boolean cudaHost = !options.cpu() && platform.arch().equals("x64") &&
			(platform.os().equals("linux") || platform.os().equals("windows"));
		boolean hasNvidia = cudaHost && NvidiaDriver.present(nvidia);
		EngineBuild build = options.llamaServer() == null ?
			BuildSelector.select(platform, options.cpu(), hasNvidia, manifest) :
			customBuild(platform, options.cpu(), hasNvidia);
		if (options.requireCuda() && build.accelerator() != Accelerator.CUDA) {
			throw new IOException("--require-cuda needs a pinned CUDA build and an NVIDIA driver.");
		}
		var consent = options.allowDownload() ? DownloadConsent.ALLOW : (DownloadConsent) (needed, bytes) -> {
			throw new MissingApproval(needed, bytes);
		};
		var launch = new Startup(server, address, initial, options.port() == 0);
		for (;;) {
			EngineBuild current = build;
			String quant = options.quant() == null ? EngineDefaults.defaultModelQuant(current) : options.quant();
			boolean pinnedCuda = options.llamaServer() == null && current.accelerator() == Accelerator.CUDA;
			StartResult result;
			try {
				result = files.<StartResult, InterruptedException>withServeArtifacts(current, quant,
					options.llamaServer(), options.model(), options.folder() != null,
					options.requireCuda() ? ancestry : null, consent, (name, completed, total) -> {}, server::cancelled, artifacts -> {
						var executable = List.of(artifacts.server().toString());
						if (options.printOnly()) {
							out.println(printCommand(launch.arguments(options, artifacts, current), artifacts.partFolders(),
								platform.os(), options.key().requested()));
							if (options.key().requested()) {
								err.println("Set LLAMA_API_KEY in your environment before running the printed command.");
							}
							return new StartResult(null, ForegroundServer.Failure.OTHER);
						}
						if (pinnedCuda && !hasCuda(server, executable, artifacts.partFolders())) {
							return new StartResult(null, ForegroundServer.Failure.CUDA);
						}
						return launch.start(options, artifacts, current, quant, key, out);
					});
			}
			catch (MissingApproval e) {
				throw new IOException(e.getMessage());
			}
			if (options.printOnly()) {
				return 0;
			}
			if (result.child() != null) {
				return result.child().waitFor();
			}
			if (pinnedCuda && result.failure() == ForegroundServer.Failure.CUDA && !server.cancelled()) {
				if (options.requireCuda()) {
					throw new IOException("CUDA unavailable or failed during startup. Check the NVIDIA driver, " +
						"CUDA runtime and available GPU memory.");
				}
				err.println("CUDA unavailable or failed during startup, retrying on CPU.");
				build = BuildSelector.cpuFallback(current, manifest);
				continue;
			}
			if (!server.cancelled()) {
				throw new IOException(switch (result.failure()) {
					case BIND -> "The embedding server could not bind its port. Choose a free port with --port.";
					case CUDA_OFFLOAD_UNCONFIRMED -> "CUDA model offload could not be verified from startup. " +
						"Check the NVIDIA driver, CUDA runtime and available GPU memory.";
					case AUTH_UNVERIFIED -> "The CUDA service did not refuse an embedding request without an API key.";
					default -> "The embedding server did not become ready. Check the server build, model and available memory.";
				});
			}
			return 1;
		}
	}

	private static boolean hasCuda(ForegroundServer server, List<String> executable, List<Path> parts)
			throws InterruptedException {
		var answer = server.probeCuda(executable, parts);
		if (answer.isEmpty() && !server.cancelled()) {
			answer = server.probeCuda(executable, parts);
		}
		return answer.orElse(true);
	}

	private static EngineBuild customBuild(Platform platform, boolean cpu, boolean hasNvidia) {
		Accelerator accelerator = Accelerator.CPU;
		if (!cpu) {
			if (hasNvidia) {
				accelerator = Accelerator.CUDA;
			}
			else if (platform.os().equals("macos") && platform.arch().equals("arm64")) {
				accelerator = Accelerator.METAL;
			}
		}
		return new EngineBuild(platform.os(), platform.arch(), "custom", accelerator);
	}

	private record Ready(String url, String model, String quant, int context, String key) {}

	private record StartResult(Process child, ForegroundServer.Failure failure) {}

	private static final class Startup {
		private final ForegroundServer server;
		private final InetAddress address;
		private final boolean auto;
		private final HashSet<Integer> ports = new HashSet<>();
		private ForegroundServer.Binding binding;

		Startup(ForegroundServer server, InetAddress address, ForegroundServer.Binding binding, boolean auto) {
			this.server = server;
			this.address = address;
			this.binding = binding;
			this.auto = auto;
		}

		List<String> arguments(ServeOptions options, EngineFiles.ServeArtifacts artifacts, EngineBuild build) {
			boolean cpu = options.cpu() ||
				(options.llamaServer() == null && build.accelerator() == Accelerator.CPU);
			var argv = ServerLaunch.arguments(List.of(artifacts.server().toString()), artifacts.model(),
				options.context(), EngineDefaults.BATCH, EngineDefaults.UBATCH, EngineDefaults.FLASH_ATTN,
				binding.host(), binding.port(), ALIAS, cpu);
			if (!options.requireCuda()) {
				return argv;
			}
			// The pinned server omits the offload evidence at its default log verbosity.
			var kitArgv = new ArrayList<>(argv);
			kitArgv.addAll(List.of("-lv", "4"));
			return kitArgv;
		}

		StartResult start(ServeOptions options, EngineFiles.ServeArtifacts artifacts, EngineBuild build,
				String quant, String key, PrintStream out) throws IOException, InterruptedException {
			long deadline = System.nanoTime() + server.startupTimeout().toNanos();
			while (!server.cancelled() && deadline - System.nanoTime() > 0) {
				ports.add(binding.port());
				var child = server.start(arguments(options, artifacts, build), artifacts.partFolders(), key, binding,
					options.requireCuda());
				long remaining = Math.max(0, deadline - System.nanoTime());
				if (server.awaitReady(child, binding, ALIAS, key, Duration.ofNanos(remaining), options.requireCuda()) &&
						server.publishReady(child, () -> announce(out, binding, quant, options.context(), key != null,
							options.requireCuda()))) {
					return new StartResult(child, ForegroundServer.Failure.OTHER);
				}
				var failure = server.failure(child);
				if (failure == ForegroundServer.Failure.OTHER && options.requireCuda() &&
						!server.cudaOffloadConfirmed(child)) {
					failure = ForegroundServer.Failure.CUDA_OFFLOAD_UNCONFIRMED;
				}
				server.stop();
				if (failure != ForegroundServer.Failure.BIND || !auto || ports.size() == MAX_AUTO_ATTEMPTS) {
					return new StartResult(null, failure);
				}
				do {
					binding = server.bind(address, 0);
				} while (ports.contains(binding.port()) && deadline - System.nanoTime() > 0);
			}
			return new StartResult(null, ForegroundServer.Failure.OTHER);
		}
	}

	private static void announce(PrintStream out, ForegroundServer.Binding binding, String quant,
			int context, boolean keyed, boolean requireCuda) {
		if (requireCuda) {
			out.println("CUDA model offload verified.");
		}
		out.println("Embedding server ready at " + binding.url() + " (model " + ALIAS + ").");
		out.println(READY_PREFIX + JSON.toJson(new Ready(binding.url().toString(), ALIAS, quant, context,
			keyed ? "set" : "unset")));
		out.flush();
	}

	private static String printCommand(List<String> argv, List<Path> parts, String os, boolean keyed) {
		if (os.equals("windows")) {
			String keyCheck = keyed ? "if (!$env:LLAMA_API_KEY) { throw 'Set LLAMA_API_KEY first' }; " : "";
			String stripKey = keyed ? "" : " -or $_.Name -eq 'LLAMA_API_KEY'";
			return "& { " + keyCheck + "$saved=@(Get-ChildItem Env: | Where-Object { " +
				"$_.Name -like 'LLAMA_ARG_*' -or $_.Name -eq 'LLAMA_API_KEY_FILE'" +
				" -or $_.Name -eq '" + ServerLaunch.SERVE_API_KEY_ENV + "'" + stripKey +
				" }); try { foreach ($item in $saved) { " +
				"[Environment]::SetEnvironmentVariable($item.Name,[NullString]::Value) }; & " +
				String.join(" ", argv.stream().map(s -> "'" + s.replace("'", "''") + "'").toList()) +
				" } finally { foreach ($item in $saved) { [Environment]::SetEnvironmentVariable($item.Name,$item.Value) } } }";
		}
		var command = new ArrayList<String>();
		if (keyed) {
			command.add("export LLAMA_API_KEY=\"${LLAMA_API_KEY:?Set LLAMA_API_KEY first}\"");
		}
		if (os.equals("linux") && !parts.isEmpty()) {
			command.add("export LD_LIBRARY_PATH=" + shellQuote(ServerLaunch.libraryPath(parts, "")) +
				"\"${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}\"");
		}
		command.add("set -- " + String.join(" ", argv.stream().map(EngineCli::shellQuote).toList()));
		// ENVIRON keeps variable names separate from values, including multiline values.
		// Quote each name before evaluation so it becomes exactly one argument to env -u.
		// Unkeyed, env -u also drops LLAMA_API_KEY itself: unset fails on a read-only variable.
		String keepKey = keyed ? " && name!=\"LLAMA_API_KEY\"" : "";
		command.add("""
			remove=$(LC_ALL=C awk 'BEGIN { q=sprintf("%c",39); for (name in ENVIRON) { \
			upper=toupper(name); if (upper ~ /^LLAMA_ARG_/ || upper=="LLAMA_API_KEY_FILE" || upper=="WRAPPER_KEY" || \
			(upper=="LLAMA_API_KEY"KEEP_KEY)) { printf("-u %s",q); \
			for (i=1; i<=length(name); i++) { c=substr(name,i,1); printf("%s", (c==q ? q "\\\\" q q : c)); }; \
			printf("%s ",q); } } }') || exit""".replace("WRAPPER_KEY", ServerLaunch.SERVE_API_KEY_ENV).replace("KEEP_KEY", keepKey));
		command.add("eval 'set -- '\"$remove\"' \"$@\"'");
		command.add("exec env \"$@\"");
		return "(" + String.join("; ", command) + ")";
	}

	private static String shellQuote(String value) {
		return "'" + value.replace("'", "'\"'\"'") + "'";
	}

	private static final class MissingApproval extends RuntimeException {
		MissingApproval(List<ManifestFile> files, long bytes) {
			super("Download approval needed for " + String.join(", ", files.stream().map(ManifestFile::name).toList())
				+ " (" + bytes + " bytes). Pass --allow-download or supply pinned files with --folder.");
		}
	}
}
