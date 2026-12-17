package ghidra.features.bsim.embedding.engine;

import static java.nio.file.StandardOpenOption.CREATE;
import static java.nio.file.StandardOpenOption.WRITE;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.function.Executable;

import ghidra.features.bsim.embedding.engine.launcher.AliveLock;

/** Stops and checks the JVMs started by one test, including any deliberately orphaned stub. */
public final class StubProcessCleanup {
	private record Launcher(Process process, Path runDir) {}

	private final List<Launcher> launchers = new CopyOnWriteArrayList<>();
	private final List<Path> stubs = new CopyOnWriteArrayList<>();
	private final List<Path> detachedLaunchers = new CopyOnWriteArrayList<>();

	public String stopOption(Path testDir) throws IOException {
		Path stop = Files.createTempDirectory(testDir, "stub-control-").resolve("stop");
		stubs.add(stop);
		return "-Dstub.stopFile=" + stop;
	}

	public Process track(Process launcher, Path runDir) {
		launchers.add(new Launcher(launcher, runDir));
		return launcher;
	}

	void trackDetached(Path runDir) {
		detachedLaunchers.add(runDir);
	}

	public void stopAndAssertExited() {
		// Request all the stops before waiting on any one process, including stubs that are
		// still starting and stubs whose launcher has already died.
		assertAll(
			() -> assertAll(stubs.stream().<Executable>map(stop -> () -> Files.writeString(stop, ""))),
			() -> assertAll(launchers.stream().<Executable>map(launcher -> () -> {
				Process process = launcher.process();
				if (!process.waitFor(10, TimeUnit.SECONDS)) {
					process.destroy();
					if (!process.waitFor(5, TimeUnit.SECONDS)) {
						process.destroyForcibly();
					}
					assertTrue(process.waitFor(5, TimeUnit.SECONDS), "Launcher JVM is still alive");
				}
			})),
			() -> assertAll(Stream.concat(
				stubs.stream().<Executable>map(stop -> () ->
					assertTrue(awaitStubExit(stop), "Stub JVM is still alive: " + stop.getParent())),
				Stream.concat(launchers.stream().map(Launcher::runDir), detachedLaunchers.stream())
					.<Executable>map(runDir -> () -> {
						long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
						while (AliveLock.launcherAlive(runDir) && System.nanoTime() - deadline < 0) {
							Thread.sleep(25);
						}
						assertFalse(AliveLock.launcherAlive(runDir), "Launcher still holds " + runDir);
					}))));
	}

	private static boolean awaitStubExit(Path stop) throws IOException, InterruptedException {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		try (var channel = FileChannel.open(StubLlamaServer.lifetimeFile(stop), CREATE, WRITE)) {
			do {
				try (var lock = channel.tryLock()) {
					if (lock != null) {
						return true;
					}
				}
				Thread.sleep(25);
			} while (System.nanoTime() - deadline < 0);
		}
		return false;
	}
}
