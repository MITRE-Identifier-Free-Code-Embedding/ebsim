package ghidra.features.bsim.embedding.identity;

import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.OptionalInt;

import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/** The test server's own behavior, so a defect in it never shows up as a provider failure. */
class FakeEmbeddingServerTest {

	private final HttpClient client = HttpClient.newHttpClient();

	@Test
	void embeddingsReturnOneVectorPerInputAndRecordTheRequest() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			HttpResponse<String> response =
				post(server, "/v1/embeddings", "{\"model\":\"m\",\"input\":[\"a\",\"b\"]}");
			assertEquals(200, response.statusCode());
			JsonObject root = json(response);
			assertEquals(2, root.getAsJsonArray("data").size());
			assertEquals(4, root.getAsJsonArray("data")
					.get(1)
					.getAsJsonObject()
					.getAsJsonArray("embedding")
					.size());
			assertEquals(List.of("a", "b"),
				FakeEmbeddingServer.inputs(server.embeddingRequests().get(0)));
		}
	}

	@Test
	void vectorForReplacesTheDefaultVector() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(text -> new float[] { text.length(), 0.5f });
			JsonObject root =
				json(post(server, "/v1/embeddings", "{\"model\":\"m\",\"input\":\"abc\"}"));
			assertEquals("[3.0,0.5]", root.getAsJsonArray("data")
					.get(0)
					.getAsJsonObject()
					.getAsJsonArray("embedding")
					.toString());
		}
	}

	@Test
	void rejectEmptyInputAnswers400OnlyForAnEmptyInput() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			assertEquals(200,
				post(server, "/v1/embeddings", "{\"input\":\"\"}").statusCode());
			server.rejectEmptyInput(true);
			assertEquals(200,
				post(server, "/v1/embeddings", "{\"input\":\"x\"}").statusCode());
			assertEquals(400,
				post(server, "/v1/embeddings", "{\"input\":[\"x\",\"\"]}").statusCode());
		}
	}

	@Test
	void tooLongAboveCountsCodePointsAndEndOfTextAndAnswersTheContextError() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(4);
			String threeCodePoints = "a" + Character.toString(0x1D400) + "b";
			assertEquals(200, post(server, "/v1/embeddings",
				"{\"input\":\"" + threeCodePoints + "\"}").statusCode());
			HttpResponse<String> tooLong =
				post(server, "/v1/embeddings", "{\"input\":[\"ok\",\"abcd\"]}");
			assertEquals(400, tooLong.statusCode());
			assertEquals("{\"error\":{\"code\":400,\"message\":\"input is too large\"," +
				"\"type\":\"exceed_context_size_error\"}}", tooLong.body());
		}
	}

	@Test
	void tokenizeReturnsCodePointsAndEndOfTextWhenAsked() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			assertEquals(404, post(server, "/tokenize", "{\"content\":\"ab\"}").statusCode());
			server.tokenizeEndpoint(true);
			String content = "a" + Character.toString(0x1D400);
			assertEquals("[97,119808]", json(post(server, "/tokenize",
				"{\"content\":\"" + content + "\",\"add_special\":false}"))
						.getAsJsonArray("tokens")
						.toString());
			assertEquals("[97,119808,-1]", json(post(server, "/tokenize",
				"{\"content\":\"" + content + "\",\"add_special\":true}"))
						.getAsJsonArray("tokens")
						.toString());
		}
	}

	@Test
	void aTokenIdArrayIsOnePromptCountedByIds() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(3);
			JsonObject root =
				json(post(server, "/v1/embeddings", "{\"input\":[97,98,-1]}"));
			assertEquals(1, root.getAsJsonArray("data").size());
			JsonObject request = server.embeddingRequests().get(0);
			assertTrue(FakeEmbeddingServer.isTokenPrompt(request));
			assertEquals(List.of(97, 98, -1), FakeEmbeddingServer.tokenIds(request));
			assertThrows(IllegalArgumentException.class, () -> FakeEmbeddingServer.inputs(request));
			assertEquals(400,
				post(server, "/v1/embeddings", "{\"input\":[97,98,99,-1]}").statusCode());
			JsonObject texts =
				JsonParser.parseString("{\"input\":[\"a\",\"b\"]}").getAsJsonObject();
			assertFalse(FakeEmbeddingServer.isTokenPrompt(texts));
		}
	}

	@Test
	void tokenizeIsRecordedAndIgnoresUnknownKeysLikeLlamaServer() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			assertEquals("[]",
				json(post(server, "/tokenize", "{\"model\":\"m\",\"prompt\":\"ab\"}"))
						.getAsJsonArray("tokens")
					.toString());
			assertEquals("[97,-1]", json(post(server, "/tokenize",
				"{\"content\":\"a\",\"add_special\":true,\"prompt\":\"zz\"}"))
						.getAsJsonArray("tokens")
						.toString());
			assertEquals(2, server.tokenizeRequests().size());
			assertEquals("a", server.tokenizeRequests().get(1).get("content").getAsString());
		}
	}

	@Test
	void vllmTokenizeNeedsModelAndPromptAndAnswersACount() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			server.vllmTokenize(true);
			assertEquals(400, post(server, "/tokenize", "{\"content\":\"ab\"}").statusCode());
			JsonObject root =
				json(post(server, "/tokenize", "{\"model\":\"m\",\"prompt\":\"ab\"}"));
			assertEquals("[97,98,-1]", root.getAsJsonArray("tokens").toString());
			assertEquals(3, root.get("count").getAsInt());
			assertEquals("[97,98]", json(post(server, "/tokenize",
				"{\"model\":\"m\",\"prompt\":\"ab\",\"add_special_tokens\":false}"))
						.getAsJsonArray("tokens")
						.toString());
		}
	}

	@Test
	void tokenizeReplyOverridesTheAnswer() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			server.tokenizeReply(request -> new FakeEmbeddingServer.Reply(422, "{}"));
			assertEquals(422, post(server, "/tokenize", "{\"content\":\"ab\"}").statusCode());
			server.tokenizeReply(request -> new FakeEmbeddingServer.Reply(-1, ""));
			assertThrows(java.io.IOException.class,
				() -> post(server, "/tokenize", "{\"content\":\"ab\"}"));
			server.tokenizeReply(null);
			assertEquals(200, post(server, "/tokenize", "{\"content\":\"ab\"}").statusCode());
		}
	}

	@Test
	void propsReportsTheContextSizeOrIsMissing() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			assertEquals(404, get(server, "/props").statusCode());
			server.contextSize(OptionalInt.of(32768));
			assertEquals(32768, json(get(server, "/props"))
					.getAsJsonObject("default_generation_settings")
					.get("n_ctx")
					.getAsInt());
		}
	}

	@Test
	void modelsListsTheConfiguredIds() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			assertEquals("m", json(get(server, "/v1/models")).getAsJsonArray("data")
					.get(0)
					.getAsJsonObject()
					.get("id")
					.getAsString());
			server.modelsListed(List.of("a", "b"));
			var data = json(get(server, "/v1/models")).getAsJsonArray("data");
			assertEquals(2, data.size());
			assertEquals("b", data.get(1).getAsJsonObject().get("id").getAsString());
		}
	}

	private HttpResponse<String> post(FakeEmbeddingServer server, String path, String body)
			throws Exception {
		return client.send(HttpRequest.newBuilder(URI.create(server.address() + path))
				.header("Content-Type", "application/json")
				.POST(HttpRequest.BodyPublishers.ofString(body))
				.build(),
			HttpResponse.BodyHandlers.ofString());
	}

	private HttpResponse<String> get(FakeEmbeddingServer server, String path) throws Exception {
		return client.send(HttpRequest.newBuilder(URI.create(server.address() + path)).GET().build(),
			HttpResponse.BodyHandlers.ofString());
	}

	private static JsonObject json(HttpResponse<String> response) {
		return JsonParser.parseString(response.body()).getAsJsonObject();
	}
}
