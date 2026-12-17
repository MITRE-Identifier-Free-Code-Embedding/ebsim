package ghidra.features.bsim.embedding.engine;

import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;

/** Starts or resolves an engine from a separate client JVM. */
public final class ReuseProbeMain {
	private ReuseProbeMain() {
	}

	public static void main(String[] args) throws Exception {
		if ("--spawn".equals(args[0])) {
			EngineProcess.spawnLauncher(Path.of(args[1]));
			return;
		}
		if ("--timeout".equals(args[0])) {
			Files.writeString(Path.of(args[1]).resolve("launcher.log"),
				"Engine server did not become ready within the startup limits.\n");
			System.exit(1);
		}
		EngineCache cache = new EngineCache(Path.of(args[0]));
		EngineSettings settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null,
			cache.root(), null, false, 15, 32768);
		ManifestFile model = new ManifestFile(args[1], ManifestFile.Kind.MODEL, "gguf", "F16",
			0, args[2], "", "", "", List.of());
		EngineManifest manifest = new EngineManifest(2, "test-model", args[3], model.name(), List.of(model));
		EngineBuild build = new EngineBuild("linux", "x64", "cpu", EngineBuild.Accelerator.CPU);
		BuiltinEngine engine = new BuiltinEngine(settings, cache, manifest,
			new Platform("linux", "x64"), NvidiaDriver.Probe.system(), Clock.systemUTC(),
			dir -> { throw new AssertionError("Reuse unexpectedly tried to spawn a launcher"); },
			HttpClient.newHttpClient());
		EngineConfig config = new EngineConfig(args[3], build, model, 32768, 1);
		EngineEndpoint endpoint = engine.ensureRunning(config, DownloadConsent.NEVER,
			(file, done, total) -> {}, () -> false);
		System.out.println(endpoint.baseUri().getPort());
	}
}
