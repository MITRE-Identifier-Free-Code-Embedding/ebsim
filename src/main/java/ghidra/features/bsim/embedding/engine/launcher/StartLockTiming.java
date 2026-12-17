package ghidra.features.bsim.embedding.engine.launcher;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.time.Duration;

/** Shared age limit for the client's start marker. */
public final class StartLockTiming {
	public static final String GUARD_NAME = "start.guard";
	public static final Duration STALE_AFTER = Duration.ofMinutes(4);

	/** Latches publication in the guard file while holding its lock. */
	public static void markPublished(FileChannel channel) throws IOException {
		var flag = ByteBuffer.wrap(new byte[] { 1 });
		while (flag.hasRemaining()) {
			channel.write(flag);
		}
	}

	private StartLockTiming() {
	}
}
