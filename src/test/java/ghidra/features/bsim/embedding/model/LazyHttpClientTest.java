package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer;

/** A provider builds its HTTP client only when it first sends a request. */
class LazyHttpClientTest {

	@Test
	void clientIsCreatedOnFirstRequestOnly() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			ModelServerEmbeddingProvider provider =
				new ModelServerEmbeddingProvider(server.address(), "m", 4, ServerAuth.none());
			assertFalse(provider.hasClient(), "constructing a provider sends nothing");
			provider.inputRule();
			provider.keyIdentity();
			assertFalse(provider.hasClient());
			provider.embedProbeVectors(List.of("int f(void) { return 0; }"));
			assertTrue(provider.hasClient());
		}
	}
}
