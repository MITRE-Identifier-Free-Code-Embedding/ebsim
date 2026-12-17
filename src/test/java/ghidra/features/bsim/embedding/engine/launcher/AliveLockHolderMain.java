package ghidra.features.bsim.embedding.engine.launcher;

import static java.nio.file.StandardOpenOption.READ;

import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;

/** Test child that holds the lock until its parent stops it. */
public final class AliveLockHolderMain {
	public static void main(String[] args) throws Exception {
		Path dir = Path.of(args[0]);
		if (args.length > 1 && args[1].equals("probe")) {
			try (var channel = FileChannel.open(dir.resolve(AliveLock.FILE_NAME), READ);
				 var ignored = channel.lock(0, Long.MAX_VALUE, true)) {
				awaitTermination();
			}
		}
		else {
			try (AliveLock ignored = AliveLock.hold(dir)) {
				awaitTermination();
			}
		}
	}

	private static void awaitTermination() throws InterruptedException {
		System.out.println("HELD");
		System.out.flush();
		new CountDownLatch(1).await();
	}
}
