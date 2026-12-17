package ghidra.features.bsim.embedding.engine;

import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

/** Attempts a start-lock transaction in a separate test JVM. */
public final class StartLockHolderMain {
	public static void main(String[] args) throws Exception {
		if (args.length > 2 && args[2].equals("hold-guard")) {
			try (var channel = FileChannel.open(Path.of(args[0]).resolve("start.guard"), StandardOpenOption.WRITE);
				 var lock = channel.lock()) {
				System.out.println("HELD");
				System.out.flush();
				System.in.read();
			}
			return;
		}
		var result = StartLock.tryAcquire(Path.of(args[0]),
			Clock.fixed(Instant.parse(args[1]), ZoneOffset.UTC));
		try (var acquired = result.orElse(null)) {
			System.out.println(acquired == null ? "BUSY" : "ACQUIRED");
		}
	}
}
