package ghidra.features.bsim.embedding.engine.launcher;

import static org.junit.jupiter.api.Assertions.*;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.engine.NoDiskPreferencesFactory;

class ServerLaunchTest {
	@TempDir
	Path scratch;

	@Test
	void foregroundArgumentsPreservePathsAndSharedFlags() {
		assertEquals(List.of("/path with spaces/llama-server", "-m", "model with spaces.gguf",
			"--embedding", "--pooling", "last", "-c", "32768", "-b", "2048", "-ub", "2048",
			"-fa", "on", "-np", "1", "--host", "127.0.0.1", "--port", "8080",
			"--alias", "BUSTA-IFCE-Qwen3-0.6B", "--no-webui", "-ngl", "0"),
			ServerLaunch.arguments(List.of("/path with spaces/llama-server"),
				Path.of("model with spaces.gguf"), 32768, 2048, 2048, "on",
				"127.0.0.1", 8080, "BUSTA-IFCE-Qwen3-0.6B", true));
		assertEquals(List.of("wrapper", "server", "-m", "model.gguf", "--embedding", "--pooling",
			"last", "-c", "2048", "-b", "2048", "-ub", "2048", "-np", "1", "--host", "::1",
			"--port", "9000", "--alias", "embedding", "--no-webui"),
			ServerLaunch.arguments(List.of("wrapper", "server"), Path.of("model.gguf"),
				2048, 2048, 2048, "", "::1", 9000, "embedding", false));
	}

	@Test
	void builtInArgumentsPutLifecycleFlagsAfterTheAliasAndBeforeGpuLayers() {
		var spec = new LaunchSpec(List.of("server"), Path.of("model.gguf"), 8192, 2048,
			2048, "on", true, "--no-webui", 30, scratch);
		var args = spec.serverArgs(8080);
		assertEquals(List.of("--alias", "--no-webui", "--metrics", "--no-webui", "--log-file",
			scratch.resolve("engine.log").toString(), "--sleep-idle-seconds", "90", "-ngl", "0"),
			args.subList(args.indexOf("--alias"), args.size()));
	}

	@Test
	void keepsPartsAheadOfTheInheritedLibraryPath() {
		var parts = List.of(Path.of("p1"), Path.of("p2"));
		assertEquals(String.join(File.pathSeparator, "p1", "p2", "old"),
			ServerLaunch.libraryPath(parts, "old"));
		assertEquals(String.join(File.pathSeparator, "p1", "p2"),
			ServerLaunch.libraryPath(parts, ""));
		assertEquals("old", ServerLaunch.libraryPath(List.of(), "old"));
	}

	@Test
	void classifiesStartupSignals() {
		assertTrue(ServerLaunch.isBindFailure("couldn't bind HTTP server socket"));
		assertFalse(ServerLaunch.isBindFailure("embedding readiness timed out"));
		assertTrue(ServerLaunch.isCudaStartupError("CUDA error: out of memory"));
		assertFalse(ServerLaunch.isCudaStartupError("embedding readiness timed out"));
		assertEquals(Optional.of(false), ServerLaunch.cudaDevices(0, List.of("Available devices:")));
		assertEquals(Optional.of(false), ServerLaunch.cudaDevices(0, List.of("MTL0: Stub GPU")));
		assertEquals(Optional.of(true), ServerLaunch.cudaDevices(0,
			List.of("Available devices:", "  CUDA0: Stub GPU")));
		assertEquals(Optional.empty(), ServerLaunch.cudaDevices(0, List.of("unrelated output")));
		assertEquals(Optional.empty(), ServerLaunch.cudaDevices(8, List.of("CUDA0: Stub GPU")));
	}

	@Test
	void inheritedKeyIsRemovedUnlessExplicitlyPassed() throws Exception {
		Path isolated = scratch.toRealPath();
		ProcessBuilder builder = new ProcessBuilder(
			Path.of(System.getProperty("java.home"), "bin", "java").toString(),
			"-Djava.util.prefs.PreferencesFactory=" + NoDiskPreferencesFactory.class.getName(),
			"-Debsim.engine.settingsFile=" + isolated.resolve("settings.properties"),
			"-Debsim.engine.cacheDir=" + isolated.resolve("cache"),
			"-cp", classes(InheritedEnvironmentCheck.class) + File.pathSeparator +
				classes(ServerLaunch.class),
			InheritedEnvironmentCheck.class.getName());
		for (String name : InheritedEnvironmentCheck.AUTH_VARIABLES) {
			builder.environment().put(name, "inherited-test-value");
		}
		for (String name : InheritedEnvironmentCheck.ARGUMENT_VARIABLES) {
			builder.environment().put(name, "1");
		}
		builder.environment().put("LD_LIBRARY_PATH", "inherited");
		Path output = isolated.resolve("environment-check.log");
		builder.redirectErrorStream(true).redirectOutput(output.toFile());
		Process child = builder.start();
		try {
			assertTrue(child.waitFor(15, TimeUnit.SECONDS), "Environment check timed out");
			assertEquals(0, child.exitValue(), () -> {
				try {
					String diagnostic = Files.readString(output);
					// The child assertions are fixed strings, but also redact the fixture values.
					return diagnostic.replace("inherited-test-value", "[redacted]")
						.replace("explicit-test-key", "[redacted]");
				}
				catch (java.io.IOException e) {
					return "Environment check failed and its diagnostics could not be read";
				}
			});
		}
		finally {
			if (child.isAlive()) {
				child.destroyForcibly();
			}
			assertTrue(child.waitFor(5, TimeUnit.SECONDS), "Environment check JVM remained alive");
		}
	}

	private static Path classes(Class<?> type) throws Exception {
		return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
	}

	public static final class InheritedEnvironmentCheck {
		private static final List<String> AUTH_VARIABLES = List.of("LLAMA_API_KEY",
			"LLAMA_ARG_API_KEY", "LLAMA_API_KEY_FILE", "LLAMA_ARG_API_KEY_FILE", "EBSIM_API_KEY");
		// Inherited llama.cpp argument variables could change the log format the
		// startup checks read, or the address the server binds.
		private static final List<String> ARGUMENT_VARIABLES = List.of("LLAMA_ARG_LOG_PREFIX",
			"LLAMA_ARG_LOG_TIMESTAMPS", "LLAMA_ARG_LOG_JSONL", "LLAMA_ARG_HOST");

		public static void main(String[] args) {
			var argv = List.of("llama-server");
			var parts = List.of(Path.of("runtime one"), Path.of("runtime two"));
			ProcessBuilder unkeyed = ServerLaunch.process(argv, parts, null);
			String explicitKey = "explicit-test-key";
			ProcessBuilder keyed = ServerLaunch.process(argv, parts, explicitKey);
			for (String name : AUTH_VARIABLES) {
				require(System.getenv().containsKey(name), "Missing inherited test environment");
				require(!unkeyed.environment().containsKey(name), "Inherited authentication in unkeyed process");
				if (!name.equals("LLAMA_API_KEY")) {
					require(!keyed.environment().containsKey(name), "Inherited authentication in keyed process");
				}
			}
			for (String name : ARGUMENT_VARIABLES) {
				require(System.getenv().containsKey(name), "Missing inherited argument variable");
				require(!unkeyed.environment().containsKey(name) && !keyed.environment().containsKey(name),
					"Inherited llama.cpp argument variable reached the server");
			}
			require(explicitKey.equals(keyed.environment().get("LLAMA_API_KEY")), "Explicit key was lost");
			require(argv.equals(keyed.command()), "Unexpected process arguments");
			require(keyed.redirectErrorStream(), "Server output streams were not merged");
			String expectedPath = System.getProperty("os.name").startsWith("Linux")
				? String.join(File.pathSeparator, "runtime one", "runtime two", "inherited")
				: "inherited";
			require(expectedPath.equals(unkeyed.environment().get("LD_LIBRARY_PATH")),
				"Unexpected library path");
		}

		private static void require(boolean condition, String message) {
			if (!condition) {
				throw new AssertionError(message);
			}
		}
	}
}
