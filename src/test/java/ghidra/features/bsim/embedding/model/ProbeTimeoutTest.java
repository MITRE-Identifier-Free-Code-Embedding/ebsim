package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer;
import ghidra.features.bsim.embedding.identity.InputRule;

/** The fingerprint probe never waits longer per attempt than the provider's own request limit. */
class ProbeTimeoutTest {

	@Test
	void probeTimeoutIsAtMostTheProviderRequestTimeout() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			// Far longer than any timeout here: a missed timeout would take 40 s per attempt.
			server.embeddingsReply((auth, body) -> {
				try {
					Thread.sleep(40_000);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				return null;
			});
			ModelServerEmbeddingProvider provider = new ModelServerEmbeddingProvider(
				server.address(), "m", 4, ServerAuth.none(), InputRule.DEFAULT,
				Duration.ofSeconds(1), false);
			long start = System.nanoTime();
			IOException e =
				assertThrows(IOException.class, () -> provider.embedProbeVectors(List.of("a")));
			long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
			assertInstanceOf(HttpTimeoutException.class, e);
			assertEquals(ModelServerEmbeddingProvider.DEFAULT_PROBE_ATTEMPTS,
				server.embeddingRequests().size());
			// Two 1 s attempts: well under one default 30 s probe attempt.
			assertTrue(millis < 30_000, "took " + millis + " ms");
		}
	}
}
