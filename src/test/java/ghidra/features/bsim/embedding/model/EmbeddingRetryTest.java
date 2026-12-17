package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.EmbeddingPurpose;
import ghidra.features.bsim.embedding.identity.InputRule;

class EmbeddingRetryTest {

	private HttpServer server;
	private final AtomicInteger embeddingRequests = new AtomicInteger();

	@AfterEach
	void stopServer() {
		if (server != null) {
			server.stop(0);
		}
	}

	private ModelServerEmbeddingProvider providerAnswering(int status) throws IOException {
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/v1/embeddings", ex -> {
			embeddingRequests.incrementAndGet();
			ex.getRequestBody().readAllBytes();
			byte[] bytes = "{}".getBytes(StandardCharsets.UTF_8);
			ex.sendResponseHeaders(status, bytes.length);
			ex.getResponseBody().write(bytes);
			ex.close();
		});
		server.start();
		return new ModelServerEmbeddingProvider(
			"http://127.0.0.1:" + server.getAddress().getPort(), "m1", 3, ServerAuth.none());
	}

	private static BsimLikeFunction function(String name) {
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "sample.exe", "x86:LE:64", "gcc", name, 0x1000,
			"int " + name + "(void) { return 0; }");
	}

	@Test
	void notImplementedIsNotRetried() throws Exception {
		ModelServerEmbeddingProvider provider = providerAnswering(501);
		assertThrows(IllegalStateException.class,
			() -> provider.embed(function("f"), EmbeddingPurpose.QUERY));
		assertEquals(1, embeddingRequests.get());
	}

	@Test
	void httpVersionNotSupportedIsNotRetried() throws Exception {
		ModelServerEmbeddingProvider provider = providerAnswering(505);
		assertThrows(IllegalStateException.class,
			() -> provider.embed(function("f"), EmbeddingPurpose.QUERY));
		assertEquals(1, embeddingRequests.get());
	}

	@Test
	void notImplementedBatchIsNotSplit() throws Exception {
		ModelServerEmbeddingProvider provider = providerAnswering(501);
		assertThrows(IllegalStateException.class, () -> provider.embedAll(
			List.of(function("f"), function("g")), EmbeddingPurpose.QUERY));
		assertEquals(1, embeddingRequests.get());
	}

	@Test
	void serviceUnavailableIsStillRetried() throws Exception {
		ModelServerEmbeddingProvider provider = providerAnswering(503);
		assertThrows(IllegalStateException.class,
			() -> provider.embed(function("f"), EmbeddingPurpose.QUERY));
		assertEquals(4, embeddingRequests.get());
	}

	@Test
	void tokenizeReportsRestartFailureWithoutRepeatingTheHook() {
		var restarts = new AtomicInteger();
		var provider = unavailableProvider().withReconnect(() -> {
			restarts.incrementAndGet();
			throw new IOException("Pinned files are missing");
		});
		var failure = assertThrows(IllegalStateException.class,
			() -> provider.embed(function("long_input"), EmbeddingPurpose.INGEST));
		assertTrue(failure.getCause().getMessage().contains("Pinned files are missing"));
		assertEquals(1, restarts.get());
	}

	@Test
	void deadGenerationDuringTokenizeFailsWithoutCuttingTheInput() {
		var checks = new AtomicInteger();
		var provider = new ModelServerEmbeddingProvider("http://127.0.0.1:1", "m1", 3,
			ServerAuth.engineKey("test-key", () -> {
				assertEquals(1, checks.incrementAndGet(), "No embedding after a rejected generation");
				return false;
			}), InputRule.DEFAULT.withMaxTokens(8));
		var failure = assertThrows(IllegalStateException.class,
			() -> provider.embed(function("long_input"), EmbeddingPurpose.INGEST));
		assertInstanceOf(ServerAuth.EngineUnavailableException.class, failure.getCause());
		assertEquals(0, provider.cutInputCount());
	}

	@Test
	void droppedBatchReconnectsOnceAcrossItsSplitLeaves() throws Exception {
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/v1/embeddings", exchange -> {
			try (exchange) {
				embeddingRequests.incrementAndGet();
				exchange.getRequestBody().readAllBytes();
			}
		});
		server.start();
		String address = "http://127.0.0.1:" + server.getAddress().getPort();
		var restarts = new AtomicInteger();
		var provider = new ModelServerEmbeddingProvider(address, "m1", 3, ServerAuth.none())
			.withReconnect(() -> {
				restarts.incrementAndGet();
				return new ModelServerEmbeddingProvider.Reconnect.Target(address, ServerAuth.none());
			});
		assertThrows(IllegalStateException.class,
			() -> provider.embedAll(List.of(function("f"), function("g")), EmbeddingPurpose.INGEST));
		assertEquals(1, restarts.get());
	}

	private static ModelServerEmbeddingProvider unavailableProvider() {
		return new ModelServerEmbeddingProvider("http://127.0.0.1:1", "m1", 3,
			ServerAuth.engineKey("test-key", () -> false), InputRule.DEFAULT.withMaxTokens(8));
	}
}
