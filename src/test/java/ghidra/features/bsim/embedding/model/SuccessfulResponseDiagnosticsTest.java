package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import com.google.gson.Gson;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

class SuccessfulResponseDiagnosticsTest {

	private static final String TOKEN = "diagnostic+fake/key=1";
	private static final Gson GSON = new Gson();
	private static final String MODELS = "{\"data\":[{\"id\":\"m\"}]}";
	private static final String VECTOR = "{\"data\":[{\"embedding\":[1,2,3]}]}";

	private static List<String> forms() {
		String json = GSON.toJson(TOKEN);
		String url = URLEncoder.encode(TOKEN, StandardCharsets.UTF_8);
		return List.of(TOKEN, url, url.toLowerCase(java.util.Locale.ROOT),
			json.substring(1, json.length() - 1));
	}

	private static List<String> invalidBodies(String echo) {
		String quoted = GSON.toJson(echo);
		return List.of("[" + quoted + "]", quoted, "[" + quoted + ",",
			"{\"data\":" + quoted + "}",
			"{\"data\":[{\"embedding\":[" + quoted + "]}]}",
			"{\"data\":[{\"index\":1e999999999,\"echo\":" + quoted + ",\"embedding\":[1,2,3]}]}");
	}

	/** Complete stack traces include cause and suppressed chains as logged by the GUI. */
	private static void assertSafe(Throwable failure) {
		assertSafe(failure, forms());
	}

	private static void assertSafe(Throwable failure, List<String> forbidden) {
		StringWriter sink = new StringWriter();
		failure.printStackTrace(new PrintWriter(sink));
		String diagnostics = sink.toString();
		for (String form : forbidden) {
			assertFalse(diagnostics.contains(form), "credential retained in throwable diagnostics");
		}
		if (failure instanceof ServerCheckException check) {
			assertFalse(check.getMessage().isBlank());
			for (String command : check.verifyCommands()) {
				for (String form : forbidden) {
					assertFalse(command.contains(form), "credential retained in verify command");
				}
			}
		}
	}

	@Test
	void parserFailuresNeverRetainResponseValues() {
		for (String form : forms()) {
			for (String body : invalidBodies(form)) {
				assertSafe(assertThrows(IOException.class,
					() -> ModelServerEmbeddingProvider.parseFirstModelId(body, "models response")));
				assertSafe(assertThrows(IOException.class,
					() -> ModelServerEmbeddingProvider.parseEmbeddings(body)));
			}
		}
	}

	@Test
	void numericCredentialInInvalidIndexIsNotDiagnosed() {
		String numericCredential = "987654321098765432109876543210";
		String body = "{\"data\":[{\"index\":" + numericCredential +
			",\"embedding\":[1,2,3]}]}";
		assertSafe(assertThrows(IOException.class,
			() -> ModelServerEmbeddingProvider.parseEmbeddings(body)), List.of(numericCredential));
	}

	@Test
	void authenticatedSuccessfulModelsErrorsAreSafe() throws Exception {
		authenticatedSuccessfulErrorsAreSafe(true);
	}

	@Test
	void authenticatedSuccessfulEmbeddingErrorsAreSafe() throws Exception {
		authenticatedSuccessfulErrorsAreSafe(false);
	}

	private void authenticatedSuccessfulErrorsAreSafe(boolean atModels) throws Exception {
		AtomicReference<String> models = new AtomicReference<>(MODELS);
		AtomicReference<String> embeddings = new AtomicReference<>(VECTOR);
		HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		try {
			server.createContext("/v1/models", ex -> reply(ex, models.get()));
			server.createContext("/v1/embeddings", ex -> reply(ex, embeddings.get()));
			server.start();
			String address = "http://127.0.0.1:" + server.getAddress().getPort();
			ServerAuth auth = ServerAuth.resolve(URI.create(address), name -> null,
				new ServerAuth.AuthSettings("TEST_KEY", TOKEN));
			for (String form : forms()) {
				for (String body : invalidBodies(form)) {
					models.set(atModels ? body : MODELS);
					embeddings.set(atModels ? VECTOR : body);
					ServerCheckException failure = assertThrows(ServerCheckException.class,
						() -> ModelServerEmbeddingProvider.discover(address, "", auth));
					assertEquals(atModels ? ServerCheckException.Stage.MODELS :
						ServerCheckException.Stage.EMBEDDINGS, failure.stage());
					assertSafe(failure);
				}
			}
			models.set(MODELS);
			embeddings.set(VECTOR);
			assertEquals(3, ModelServerEmbeddingProvider.discover(address, "", auth).dimension());
		}
		finally {
			server.stop(0);
		}
	}

	private static void reply(HttpExchange exchange, String body) throws IOException {
		try {
			exchange.getRequestBody().readAllBytes();
			assertTrue(("Bearer " + TOKEN).equals(
				exchange.getRequestHeaders().getFirst("Authorization")), "authenticated request");
			byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
			exchange.sendResponseHeaders(200, bytes.length);
			exchange.getResponseBody().write(bytes);
		}
		finally {
			exchange.close();
		}
	}
}
