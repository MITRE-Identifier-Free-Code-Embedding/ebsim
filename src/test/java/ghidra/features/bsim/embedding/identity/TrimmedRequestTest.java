package ghidra.features.bsim.embedding.identity;

import static ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.inputs;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;

/**
 * The provider sends every input trimmed with {@code trim-v1}. {@link BsimLikeFunction} already
 * applies {@link String#trim()} to its body and rejects a blank one, so the fixtures use bodies
 * whose ends survive that (U+00A0, U+0085, U+2029, U+3000) but not {@code trim-v1}.
 */
class TrimmedRequestTest {

	private static final AtomicLong NEXT_ADDRESS = new AtomicLong(0x1000);
	private static final String SPACED_F = "\u00a0\nint f(void) { return 0; }\n\n\u2029";
	private static final String ONLY_SPACES = "\u00a0\n\t\u0085\u3000";

	@Test
	void ingestAndQueryInputsAreTrimmedBeforeSending() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			var provider =
				new ModelServerEmbeddingProvider(server.address(), "m", 4, ServerAuth.none());
			provider.embedAll(List.of(fn(SPACED_F), fn(" g\u3000")), EmbeddingPurpose.INGEST);
			provider.embed(fn("\u2028 q \u00a0"), EmbeddingPurpose.QUERY);
			List<JsonObject> requests = server.embeddingRequests();
			assertEquals(2, requests.size());
			assertEquals(List.of("int f(void) { return 0; }", "g"), inputs(requests.get(0)));
			assertEquals(List.of("q"), inputs(requests.get(1)));
		}
	}

	@Test
	void storedBodyStaysUntrimmed(@TempDir Path dir) throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			var provider =
				new ModelServerEmbeddingProvider(server.address(), "m", 4, ServerAuth.none());
			EmbeddingProvider delegating = (f, purpose) -> provider.embed(f, purpose);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore
					.open(new EmbeddingDatabaseConfig(dir, server.address(), "m", 4));
			assertEquals(1, store.addFunctions(List.of(fn(SPACED_F)), delegating));
			assertEquals(SPACED_F, store.listFunctions().get(0).body());
			assertEquals(List.of("int f(void) { return 0; }"),
				inputs(server.embeddingRequests().get(0)));
		}
	}

	@Test
	void emptyAfterTrimIsSentAsEmptyString() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			var provider =
				new ModelServerEmbeddingProvider(server.address(), "m", 4, ServerAuth.none());
			List<EmbeddingVector> vectors =
				provider.embedAll(List.of(fn(ONLY_SPACES)), EmbeddingPurpose.INGEST);
			assertEquals(1, vectors.size());
			assertEquals(4, vectors.get(0).dimension());
			JsonObject request = server.embeddingRequests().get(0);
			assertTrue(request.get("input").isJsonPrimitive(),
				"a single input is sent as a string: " + request);
			assertEquals("", request.get("input").getAsString());
		}
	}

	@Test
	void serverRejectingEmptyInputFailsLoudly() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.rejectEmptyInput(true);
			var provider =
				new ModelServerEmbeddingProvider(server.address(), "m", 4, ServerAuth.none());
			IllegalStateException failure = assertThrows(IllegalStateException.class,
				() -> provider.embedAll(List.of(fn("a"), fn(ONLY_SPACES)),
					EmbeddingPurpose.INGEST));
			assertTrue(failure.getCause().getMessage().contains("HTTP 400"),
				failure.getCause().getMessage());
			assertTrue(server.embeddingRequests()
					.stream()
					.anyMatch(r -> inputs(r).contains("")),
				"the trimmed empty input reached the server");
		}
	}

	@Test
	void serverRejectingEmptyInputLeavesTheStoreUnchanged(@TempDir Path dir) throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.rejectEmptyInput(true);
			var provider =
				new ModelServerEmbeddingProvider(server.address(), "m", 4, ServerAuth.none());
			EmbeddingProvider delegating = new EmbeddingProvider() {
				@Override
				public EmbeddingVector embed(BsimLikeFunction f, EmbeddingPurpose purpose) {
					return provider.embed(f, purpose);
				}

				@Override
				public List<EmbeddingVector> embedAll(List<BsimLikeFunction> functions,
						EmbeddingPurpose purpose) {
					return provider.embedAll(functions, purpose);
				}
			};
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore
					.open(new EmbeddingDatabaseConfig(dir, server.address(), "m", 4));
			assertThrows(IllegalStateException.class, () -> store
					.addFunctions(List.of(fn("a"), fn(ONLY_SPACES)), delegating));
			assertEquals(List.of(), store.listFunctions());
		}
	}

	@Test
	void discoverProbeIsTrimmed() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			ModelServerEmbeddingProvider.discover(server.address(), "", ServerAuth.none());
			assertEquals(List.of("int bsim_embedding_probe(void) { return 0; }"),
				inputs(server.embeddingRequests().get(0)));
		}
	}

	@Test
	void providerReportsItsInputRuleAddressAndModel() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			var byDefault =
				new ModelServerEmbeddingProvider(server.address(), " m ", 4, ServerAuth.none());
			assertEquals(InputRule.DEFAULT, byDefault.inputRule());
			assertEquals(server.address() + "/v1/models", byDefault.serverAddress());
			assertEquals("m", byDefault.modelId());

			InputRule small = InputRule.DEFAULT.withMaxTokens(100);
			var explicit = new ModelServerEmbeddingProvider(server.address(), "m", 4,
				ServerAuth.none(), small);
			assertEquals(small, explicit.inputRule());
			assertThrows(NullPointerException.class, () -> new ModelServerEmbeddingProvider(
				server.address(), "m", 4, ServerAuth.none(), null));
		}
	}

	private static BsimLikeFunction fn(String body) {
		long address = NEXT_ADDRESS.getAndIncrement();
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "sample.exe",
			"x86:LE:64", "gcc", "f_" + Long.toHexString(address), address, body);
	}
}
