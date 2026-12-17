package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.EmbeddingPurpose;
import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer;
import ghidra.features.bsim.embedding.identity.InputRule;
import ghidra.util.DefaultErrorLogger;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;

/** A hanging {@code /tokenize} costs one timeout per provider, not one per long input. */
class TokenizeTimeoutTest {

	@BeforeEach
	void silenceLog() {
		Msg.setErrorLogger(new SilentLogger());
	}

	@AfterEach
	void restoreLog() {
		Msg.setErrorLogger(new DefaultErrorLogger());
	}

	@Test
	void aHangingTokenizeIsWaitedForOnceAndInputsAreSentAsTheyAre() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			server.tokenizeReply(request -> {
				try {
					Thread.sleep(3_000);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				return null;
			});
			var provider = new ModelServerEmbeddingProvider(server.address(), "m", 4,
				ServerAuth.none(), InputRule.DEFAULT, Duration.ofMillis(400), false);
			long start = System.nanoTime();
			provider.embedAll(List.of(fn("b".repeat(40_000)), fn("c".repeat(40_000))),
				EmbeddingPurpose.INGEST);
			long millis = (System.nanoTime() - start) / 1_000_000;
			assertEquals(1, server.tokenizeRequests().size(), "no retry, then remembered");
			assertEquals(2, server.embeddingRequests().size());
			assertEquals(0, provider.cutInputCount());
			assertTrue(millis < 2_500, "one timeout, not one per input: " + millis + " ms");
		}
	}

	private static BsimLikeFunction fn(String body) {
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "sample.exe",
			"x86:LE:64", "gcc", "f", 0x1000, body);
	}

	private static final class SilentLogger implements ErrorLogger {
		@Override
		public void trace(Object originator, Object message) {
		}

		@Override
		public void trace(Object originator, Object message, Throwable throwable) {
		}

		@Override
		public void debug(Object originator, Object message) {
		}

		@Override
		public void debug(Object originator, Object message, Throwable throwable) {
		}

		@Override
		public void info(Object originator, Object message) {
		}

		@Override
		public void info(Object originator, Object message, Throwable throwable) {
		}

		@Override
		public void warn(Object originator, Object message) {
		}

		@Override
		public void warn(Object originator, Object message, Throwable throwable) {
		}

		@Override
		public void error(Object originator, Object message) {
		}

		@Override
		public void error(Object originator, Object message, Throwable throwable) {
		}
	}
}
