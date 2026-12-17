package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import ghidra.features.bsim.embedding.DisconnectingHttpServer;

class ServerDiscoveryTest {

	private HttpServer server;
	private final AtomicInteger modelsRequests = new AtomicInteger();
	private final AtomicInteger embeddingsRequests = new AtomicInteger();
	private final AtomicReference<String> embeddingsBody = new AtomicReference<>();

	@AfterEach
	void stopServer() {
		if (server != null) {
			server.stop(0);
		}
	}

	private int startServer(int modelsStatus, String modelsBody, int embStatus, String embBody)
			throws IOException {
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/v1/models", ex -> {
			modelsRequests.incrementAndGet();
			reply(ex, modelsStatus, modelsBody);
		});
		server.createContext("/v1/embeddings", ex -> {
			embeddingsRequests.incrementAndGet();
			embeddingsBody.set(new String(ex.getRequestBody().readAllBytes(),
				StandardCharsets.UTF_8));
			reply(ex, embStatus, embBody);
		});
		server.start();
		return server.getAddress().getPort();
	}

	private static void reply(com.sun.net.httpserver.HttpExchange ex, int status, String body)
			throws IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		ex.getRequestBody().readAllBytes();
		ex.getResponseHeaders().add("Content-Type", "application/json");
		ex.sendResponseHeaders(status, bytes.length);
		ex.getResponseBody().write(bytes);
		ex.close();
	}

	private static ServerCheckException discoverFailure(String address) {
		return assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover(address, "", ServerAuth.none()));
	}

	@Test
	void disconnectBeforeModelsResponseFailsAtModelsStage() throws Exception {
		try (var endpoint = new DisconnectingHttpServer()) {
			String address = endpoint.address();
			ServerCheckException e = discoverFailure(address);
			assertEquals(ServerCheckException.Stage.MODELS, e.stage());
			assertInstanceOf(IOException.class, e.getCause());
			assertTrue(e.explanation().startsWith("Model list check failed:"), e.explanation());
			assertEquals("curl '" + address + "/v1/models'", e.verifyCommands().get(0));
		}
	}

	@Test
	void modelsNotFoundFailsAtModelsStage() throws Exception {
		int port = startServer(404, "{}", 404, "{}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("HTTP 404"), e.explanation());
		assertTrue(e.explanation().contains("/v1/models"), e.explanation());
	}

	@Test
	void noModelsListedFailsAtModelsStage() throws Exception {
		int port = startServer(200, "{\"data\":[]}", 404, "{}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("lists no models"), e.explanation());
	}

	@Test
	void modelsDataObjectFailsAtModelsStage() throws Exception {
		int port = startServer(200, "{\"data\":{\"id\":\"m\"}}", 404, "{}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("no \"data\" array"), e.explanation());
	}

	@Test
	void modelsEntryThatIsNotAnObjectFailsAtModelsStage() throws Exception {
		int port = startServer(200, "{\"data\":[\"m1\"]}", 404, "{}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("no usable model id"), e.explanation());
	}

	@Test
	void modelIdThatIsNotAStringFailsAtModelsStage() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":{}}]}", 404, "{}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("no usable model id"), e.explanation());
	}

	@Test
	void malformedModelEntriesAreSkippedWhenAUsableIdRemains() throws Exception {
		int port = startServer(200, "{\"data\":[\"x\",null,{},{\"id\":null},{\"id\":5}," +
			"{\"id\":\"\"},{\"id\":{}},{\"id\":\"m1\"}]}", 200,
			"{\"data\":[{\"index\":0,\"embedding\":[0.1,0.2,0.3]}]}");
		EmbeddingServerMetadata metadata =
			ModelServerEmbeddingProvider.discover("http://127.0.0.1:" + port, "",
				ServerAuth.none());
		assertEquals("m1", metadata.modelId());
		assertEquals(3, metadata.dimension());
	}

	@Test
	void malformedEntriesAreLeftOutOfTheOfferedModels() throws Exception {
		int port = startServer(200,
			"{\"data\":[{\"id\":\"a\"},7,{\"name\":\"x\"},{\"id\":\"b\"}]}", 404, "{}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertEquals(List.of("a", "b"), e.offeredModels());
	}

	@Test
	void onlyMalformedModelEntriesFailAtModelsStage() throws Exception {
		int port = startServer(200, "{\"data\":[7,null,{\"id\":null},{\"id\":\" \"}]}",
			404, "{}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("no usable model id"), e.explanation());
		assertTrue(e.explanation().contains("4 entries"), e.explanation());
		assertEquals(0, embeddingsRequests.get());
	}

	@Test
	void oddModelListBodiesFailAsServerChecksNotUncheckedExceptions() throws Exception {
		for (String body : List.of("[]", "null", "\"text\"", "{\"data\":null}",
			"{\"data\":[[]]}", "{\"data\":[{\"id\":[\"m\"]}]}", "{\"data\":")) {
			stopServer();
			int port = startServer(200, body, 404, "{}");
			ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
			assertEquals(ServerCheckException.Stage.MODELS, e.stage(), body);
		}
	}

	@Test
	void repeatedModelIdsAreListedOnce() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"},{\"id\":\"m1\"}]}", 200,
			"{\"data\":[{\"index\":0,\"embedding\":[0.1,0.2,0.3]}]}");
		assertEquals("m1", ModelServerEmbeddingProvider.discover("http://127.0.0.1:" + port, "",
			ServerAuth.none()).modelId());
	}

	@Test
	void embeddingThatIsNotAnArrayFailsAtEmbeddingsStage() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 200,
			"{\"data\":[{\"embedding\":\"x\"}]}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertTrue(e.explanation().contains("no embedding vector"), e.explanation());
	}

	@Test
	void embeddingWithNonNumericValueFailsAtEmbeddingsStage() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 200,
			"{\"data\":[{\"embedding\":[0.1,\"a\",[1]]}]}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertTrue(e.explanation().contains("non-numeric value at position 1"), e.explanation());
	}

	@Test
	void embeddingDataEntryThatIsNotAnObjectFailsAtEmbeddingsStage() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 200,
			"{\"data\":[[0.1,0.2]]}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertTrue(e.explanation().contains("not an object"), e.explanation());
	}

	@Test
	void allZeroEmbeddingFailsAtEmbeddingsStage() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 200,
			"{\"data\":[{\"embedding\":[0,0,0]}]}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertTrue(e.explanation().contains("all zeros"), e.explanation());
	}

	@Test
	void fractionalEmbeddingIndexFailsAtEmbeddingsStage() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 200,
			"{\"data\":[{\"index\":0.5,\"embedding\":[0.1]}]}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertTrue(e.explanation().contains("index"), e.explanation());
	}

	@Test
	void embeddingsNotFoundNamesVllmFlags() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 404, "{}");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertTrue(e.explanation().contains("--runner pooling --convert embed"),
			e.explanation());
		assertTrue(e.explanation().contains("Apple Silicon"), e.explanation());
		String second = e.verifyCommands().get(1);
		assertTrue(second.contains("/v1/embeddings"), second);
		assertTrue(second.contains("\"model\":\"m1\""), second);
	}

	@Test
	void embeddingsVerifyCurlRepeatsTheRealRequest() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 400, "bad");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		String sent = embeddingsBody.get();
		assertTrue(sent.contains("\"truncate_prompt_tokens\":-1"), sent);
		assertEquals("curl 'http://127.0.0.1:" + port + "/v1/embeddings'"
			+ " -H 'Content-Type: application/json' -d '" + sent.replace("'", "'\\''") + "'",
			e.verifyCommands().get(1));
	}

	@Test
	void embeddingsRejectedShowsTruncatedBody() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 400, "x".repeat(2000));
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertTrue(e.explanation().contains("HTTP 400"), e.explanation());
		assertTrue(e.explanation().length() < 700, "length " + e.explanation().length());
	}

	@Test
	void embeddingsHtmlErrorPageIsStrippedToReadableText() throws Exception {
		String html = "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n"
			+ "        <meta charset=\"utf-8\">\n        <title>Error response</title>\n"
			+ "    </head>\n    <body>\n        <h1>Error response</h1>\n"
			+ "        <p>Error code: 501</p>\n"
			+ "        <p>Message: Unsupported method ('POST').</p>\n"
			+ "    </body>\n</html>\n";
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 501, html);
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertTrue(e.explanation().contains("501"), e.explanation());
		assertTrue(e.explanation().contains("Unsupported method"), e.explanation());
		assertTrue(e.explanation().contains("POST /v1/embeddings"), e.explanation());
		assertFalse(e.explanation().contains("<"), e.explanation());
	}

	@Test
	void checkDoesNotRetryServerErrors() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 503, "busy");
		ServerCheckException e = discoverFailure("http://127.0.0.1:" + port);
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertEquals(1, embeddingsRequests.get());
	}

	@Test
	void slowEmbeddingsAnswerTimesOutOnceAtEmbeddingsStage() throws Exception {
		int port = startSlowServer(false);
		long start = System.nanoTime();
		ServerCheckException e = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover("http://127.0.0.1:" + port, "",
				ServerAuth.none(), Duration.ofMillis(300)));
		long millis = (System.nanoTime() - start) / 1_000_000;
		assertEquals(ServerCheckException.Stage.EMBEDDINGS, e.stage());
		assertTrue(e.explanation().contains("did not answer"), e.explanation());
		assertEquals(1, embeddingsRequests.get());
		assertTrue(millis < 2000, "took " + millis + " ms");
	}

	@Test
	void slowModelListTimesOutOnceAtModelsStage() throws Exception {
		int port = startSlowServer(true);
		long start = System.nanoTime();
		ServerCheckException e = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover("http://127.0.0.1:" + port, "",
				ServerAuth.none(), Duration.ofMillis(300)));
		long millis = (System.nanoTime() - start) / 1_000_000;
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("did not answer"), e.explanation());
		assertEquals(1, modelsRequests.get());
		assertTrue(millis < 2000, "took " + millis + " ms");
	}

	/** A server whose model list (or embeddings endpoint) answers only after three seconds. */
	private int startSlowServer(boolean slowModels) throws IOException {
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
		server.createContext("/v1/models", ex -> {
			modelsRequests.incrementAndGet();
			if (slowModels) {
				pause();
			}
			reply(ex, 200, "{\"data\":[{\"id\":\"m1\"}]}");
		});
		server.createContext("/v1/embeddings", ex -> {
			embeddingsRequests.incrementAndGet();
			pause();
			reply(ex, 200, "{\"data\":[{\"embedding\":[0.1]}]}");
		});
		server.start();
		return server.getAddress().getPort();
	}

	private static void pause() {
		try {
			Thread.sleep(3000);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}

	@Test
	void workingServerReturnsMetadata() throws Exception {
		int port = startServer(200, "{\"data\":[{\"id\":\"m1\"}]}", 200,
			"{\"data\":[{\"index\":0,\"embedding\":[0.1,0.2,0.3]}]}");
		EmbeddingServerMetadata metadata =
			ModelServerEmbeddingProvider.discover("http://127.0.0.1:" + port, "",
				ServerAuth.none());
		assertEquals("m1", metadata.modelId());
		assertEquals(3, metadata.dimension());
	}

	@Test
	void addressIsNormalizedInCommands() throws Exception {
		int port = startServer(404, "{}", 404, "{}");
		ServerCheckException e = discoverFailure("127.0.0.1:" + port + "/v1/embeddings");
		assertEquals("curl 'http://127.0.0.1:" + port + "/v1/models'", e.verifyCommands().get(0));
	}
}
