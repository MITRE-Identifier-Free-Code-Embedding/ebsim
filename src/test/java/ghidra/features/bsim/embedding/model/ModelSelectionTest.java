package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ghidra.features.bsim.embedding.DisconnectingHttpServer;

class ModelSelectionTest {

	private HttpServer server;
	private final List<String> embeddingBodies = new CopyOnWriteArrayList<>();

	@AfterEach
	void stopServer() {
		if (server != null) {
			server.stop(0);
		}
	}

	private String startServer(String... ids) throws IOException {
		StringBuilder models = new StringBuilder("{\"data\":[");
		for (int i = 0; i < ids.length; i++) {
			models.append(i == 0 ? "" : ",").append("{\"id\":\"").append(ids[i]).append("\"}");
		}
		models.append("]}");
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/v1/models", ex -> reply(ex, models.toString(), false));
		server.createContext("/v1/embeddings", ex -> reply(ex,
			"{\"data\":[{\"index\":0,\"embedding\":[0.1,0.2,0.3]}]}", true));
		server.start();
		return "http://127.0.0.1:" + server.getAddress().getPort();
	}

	private void reply(HttpExchange ex, String body, boolean record) throws IOException {
		String request = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
		if (record) {
			embeddingBodies.add(request);
		}
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		ex.getResponseHeaders().add("Content-Type", "application/json");
		ex.sendResponseHeaders(200, bytes.length);
		ex.getResponseBody().write(bytes);
		ex.close();
	}

	private static ServerCheckException failure(String address, String requested) {
		return assertThrows(ServerCheckException.class, () -> ModelServerEmbeddingProvider
				.discover(address, requested, ServerAuth.none()));
	}

	@Test
	void singleModelIsUsedWhenNoneRequested() throws Exception {
		String address = startServer("only");
		EmbeddingServerMetadata metadata =
			ModelServerEmbeddingProvider.discover(address, "", ServerAuth.none());
		assertEquals("only", metadata.modelId());
		assertEquals(3, metadata.dimension());
	}

	@Test
	void requestedListedModelIsUsed() throws Exception {
		String address = startServer("a", "b", "c");
		EmbeddingServerMetadata metadata =
			ModelServerEmbeddingProvider.discover(address, "b", ServerAuth.none());
		assertEquals("b", metadata.modelId());
		assertEquals(1, embeddingBodies.size());
		assertTrue(embeddingBodies.get(0).contains("\"model\":\"b\""), embeddingBodies.get(0));
	}

	@Test
	void requestedUnlistedModelFails() throws Exception {
		String address = startServer("a", "b", "c");
		ServerCheckException e = failure(address, "zz");
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("zz"), e.explanation());
		assertTrue(e.explanation().contains("a, b, c"), e.explanation());
		assertEquals(List.of("a", "b", "c"), e.offeredModels());
		assertTrue(embeddingBodies.isEmpty());
	}

	@Test
	void severalModelsWithoutRequestFails() throws Exception {
		String address = startServer("a", "b", "c");
		ServerCheckException e = failure(address, "");
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("Choose one"), e.explanation());
		assertTrue(e.explanation().contains("a, b, c"), e.explanation());
		assertEquals(List.of("a", "b", "c"), e.offeredModels());
	}

	@Test
	void longModelListIsCapped() throws Exception {
		List<String> ids = new ArrayList<>();
		for (int i = 1; i <= 25; i++) {
			ids.add("m" + String.format("%02d", i));
		}
		String address = startServer(ids.toArray(new String[0]));
		ServerCheckException e = failure(address, "");
		assertTrue(e.explanation().contains("m20"), e.explanation());
		assertFalse(e.explanation().contains("m21"), e.explanation());
		assertTrue(e.explanation().contains("and 5 more"), e.explanation());
		assertEquals(ids, e.offeredModels());
	}

	@Test
	void otherFailuresOfferNoModels() throws Exception {
		try (var endpoint = new DisconnectingHttpServer()) {
			ServerCheckException e = failure(endpoint.address(), "");
			assertTrue(e.offeredModels().isEmpty());
		}
	}
}
