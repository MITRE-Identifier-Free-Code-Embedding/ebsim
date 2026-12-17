package ghidra.features.bsim.embedding.engine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import ghidra.features.bsim.embedding.engine.launcher.ServerLaunch;

/** Looks for an NVIDIA driver without starting the embedding engine. */
public final class NvidiaDriver {
	private static final Pattern GPU_LINE = Pattern.compile("^GPU [0-9]+:");
	private static final Duration SMI_TIMEOUT = Duration.ofSeconds(5);
	private static final String SMI_COMMAND = "nvidia-smi";

	private NvidiaDriver() {
	}

	public record Probe(Predicate<Path> exists, Function<List<String>, Optional<String>> run,
			String osName, Map<String, String> env) {
		public Probe {
			Objects.requireNonNull(osName, "osName");
		}

		public static Probe system() {
			return new Probe(Files::isRegularFile, NvidiaDriver::runSystemCommand,
				System.getProperty("os.name"), System.getenv());
		}
	}

	public static boolean present(Probe probe) {
		Optional<Path> executable;
		switch (Platform.normalizeOs(probe.osName())) {
			case "linux" -> {
				if (probe.exists().test(Path.of("/proc/driver/nvidia/version"))) {
					return true;
				}
				executable = Optional.of(Path.of("/usr/bin/nvidia-smi").toAbsolutePath())
					.filter(probe.exists());
			}
			case "windows" -> {
				if (windowsPath(probe, "SystemRoot", "System32", "nvcuda.dll")
						.filter(probe.exists()).isPresent()) {
					return true;
				}
				executable = windowsExecutable(probe, "SystemRoot", "System32", "nvidia-smi.exe")
					.or(() -> windowsExecutable(probe, "ProgramFiles", "NVIDIA Corporation",
						"NVSMI", "nvidia-smi.exe"));
			}
			default -> {
				return false;
			}
		}
		return probe.run().apply(List.of(executable.map(Path::toString).orElse(SMI_COMMAND), "-L"))
			.map(output -> output.lines().anyMatch(line -> GPU_LINE.matcher(line).find()))
			.orElse(false);
	}

	private static Optional<Path> windowsExecutable(Probe probe, String rootVar, String... parts) {
		return windowsPath(probe, rootVar, parts).filter(Path::isAbsolute).filter(probe.exists());
	}

	private static Optional<Path> windowsPath(Probe probe, String rootVar, String... parts) {
		String root = probe.env().get(rootVar);
		if (root == null || root.isBlank()) {
			return Optional.empty();
		}
		try {
			return Optional.of(Path.of(root, parts));
		}
		catch (InvalidPathException e) {
			return Optional.empty();
		}
	}

	private static Optional<String> runSystemCommand(List<String> command) {
		try {
			return runCommand(command, SMI_TIMEOUT, Path.of(System.getProperty("java.io.tmpdir")));
		}
		catch (IOException e) {
			EngineLog.warn(NvidiaDriver.class, e.getMessage(), e);
			return Optional.empty();
		}
	}

	static Optional<String> runCommand(List<String> command, Duration timeout, Path tempDir)
			throws IOException {
		// Redirect stdout so the child can finish even if its output fills a pipe.
		Path output;
		try {
			output = Files.createTempFile(tempDir, "ebsim-nvidia-smi-", ".txt");
		}
		catch (IOException e) {
			throw new IOException("Could not create temporary NVIDIA probe output.", e);
		}

		Process process = null;
		try {
			try {
				var builder = new ProcessBuilder(command)
					.redirectOutput(output.toFile())
					.redirectError(ProcessBuilder.Redirect.DISCARD);
				builder.environment().remove(ServerLaunch.SERVE_API_KEY_ENV);
				process = builder.start();
			}
			catch (IOException e) {
				return Optional.empty();
			}
			if (process.waitFor(timeout.toNanos(), TimeUnit.NANOSECONDS) && process.exitValue() == 0) {
				// Only the ASCII GPU line prefix is used.
				return Optional.of(Files.readString(output, StandardCharsets.ISO_8859_1));
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
		finally {
			if (process != null && process.isAlive()) {
				// Windows can hold the redirected file open until the child exits.
				process.onExit().thenRun(() -> deleteOutput(output));
				process.destroyForcibly();
			}
			else {
				deleteOutput(output);
			}
		}
		return Optional.empty();
	}

	private static void deleteOutput(Path output) {
		try {
			Files.deleteIfExists(output);
		}
		catch (IOException e) {
			EngineLog.warn(NvidiaDriver.class, "Could not delete temporary NVIDIA probe output (" +
				e.getClass().getSimpleName() + ").", null);
			output.toFile().deleteOnExit();
		}
	}
}
