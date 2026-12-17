package ghidra.features.bsim.embedding.engine;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.TRUNCATE_EXISTING;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import ghidra.features.bsim.embedding.engine.launcher.EngineLauncher;
import ghidra.features.bsim.embedding.engine.launcher.OwnerOnlyFiles;

/** Launches the standalone engine owner without depending on the client's streams or class path. */
public final class EngineProcess {
	private EngineProcess() {
	}

	public static Process spawnLauncher(Path runDir) throws IOException {
		boolean windows = Platform.current().os().equals("windows");
		Path java = Path.of(System.getProperty("java.home"), "bin", windows ? "javaw.exe" : "java");
		Path source;
		try {
			source = Path.of(EngineLauncher.class.getProtectionDomain().getCodeSource().getLocation().toURI());
		}
		catch (URISyntaxException | IllegalArgumentException e) {
			throw new IOException("Could not locate the built-in engine launcher classes.", e);
		}

		Path log = runDir.resolve("launcher.log");
		OwnerOnlyFiles.ensurePrivateFile(log);
		Files.writeString(log, "", WRITE, TRUNCATE_EXISTING, NOFOLLOW_LINKS);
		var builder = new ProcessBuilder(java.toString(), "-Xmx64m", "-cp", source.toString(),
			EngineLauncher.class.getName(), runDir.toAbsolutePath().normalize().toString())
			.redirectErrorStream(true)
			.redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile()));
		builder.environment().remove("LLAMA_API_KEY");
		return builder.start();
	}

	/** Requests shutdown of an owned, unpublished launcher, or detaches from a published one. */
	public static void stopStartingLauncher(Process launcher, Path runDir) throws IOException, InterruptedException {
		if (!launcher.isAlive()) {
			return;
		}
		try (var command = launcher.getOutputStream()) {
			if (!StartLock.requestStartupStop(runDir, launcher, command)) {
				return;
			}
		}
		catch (IOException e) {
			if (launcher.isAlive()) {
				throw e;
			}
		}
		long started = System.nanoTime();
		do {
			// Publication can win after the write but before the launcher reads its command.
			if (launcher.waitFor(250, TimeUnit.MILLISECONDS) || StartLock.launcherPublished(runDir)) {
				return;
			}
		} while (System.nanoTime() - started < TimeUnit.SECONDS.toNanos(15));
		throw new IOException("Timed out waiting for the cancelled engine launcher to stop.");
	}
}
