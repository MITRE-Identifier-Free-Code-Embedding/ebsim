package ghidra.features.bsim.embedding.identity;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;
import java.util.Random;
import java.util.function.BiFunction;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.Executors;
import java.util.function.Function;

import com.google.gson.*;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * A local OpenAI-compatible embedding server for tests, with the llama-server extras EBSim reads
 * ({@code /tokenize}, {@code /props}). One "token" is one code point, and {@code -1} is the
 * end-of-text token. Like llama-server, a text prompt counts its code points plus the end-of-text
 * token, an {@code input} given as token ids is one prompt of exactly those tokens, and
 * {@code /tokenize} appends {@code -1} when asked for special tokens. {@code /tokenize} speaks
 * llama.cpp ({@code content}, {@code add_special}) or, after {@link #vllmTokenize}, vLLM
 * ({@code model}, {@code prompt}, {@code add_special_tokens}). Every embedding and tokenize request
 * body is kept, in order, for assertions.
 */
public final class FakeEmbeddingServer implements AutoCloseable {

	static final String TOO_LARGE_BODY =
		"{\"error\":{\"code\":400,\"message\":\"input is too large\"," +
			"\"type\":\"exceed_context_size_error\"}}";
	static final String EMPTY_INPUT_BODY =
		"{\"error\":{\"code\":400,\"message\":\"input must not be empty\"," +
			"\"type\":\"invalid_request_error\"}}";

	private final HttpServer server;
	private final ExecutorService executor = Executors.newCachedThreadPool();
	private final List<JsonObject> embeddingRequests = new CopyOnWriteArrayList<>();
	private final List<JsonObject> tokenizeRequests = new CopyOnWriteArrayList<>();
	private volatile Function<String, float[]> vectorFor = FakeEmbeddingServer::hashVector;
	private volatile boolean rejectEmptyInput;
	private volatile int tooLongAbove = Integer.MAX_VALUE;
	private volatile boolean tokenizeEndpoint;
	private volatile boolean vllmTokenize;
	private volatile Function<JsonObject, Reply> tokenizeReply;
	private volatile OptionalInt contextSize = OptionalInt.empty();
	private volatile boolean topLevelContext;
	private volatile Reply propsReply;
	private volatile Runnable onProps;
	private final AtomicInteger propsRequests = new AtomicInteger();
	private volatile OptionalInt maxModelLen = OptionalInt.empty();
	private volatile BiFunction<String, JsonObject, Reply> embeddingsReply;
	private volatile List<String> modelsListed = List.of("m");

	private FakeEmbeddingServer(HttpServer server) {
		this.server = server;
	}

	public static FakeEmbeddingServer start() throws IOException {
		HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		FakeEmbeddingServer fake = new FakeEmbeddingServer(server);
		server.createContext("/v1/models", fake::handleModels);
		server.createContext("/v1/embeddings", fake::handleEmbeddings);
		server.createContext("/tokenize", fake::handleTokenize);
		server.createContext("/props", fake::handleProps);
		// Several handlers at once, so a slow /tokenize never holds up /v1/embeddings.
		server.setExecutor(fake.executor);
		server.start();
		return fake;
	}

	/** The server root, for example {@code http://127.0.0.1:54321}. */
	public String address() {
		return "http://127.0.0.1:" + server.getAddress().getPort();
	}

	/** Every {@code /v1/embeddings} request body received so far, in order. */
	public List<JsonObject> embeddingRequests() {
		return List.copyOf(embeddingRequests);
	}

	/** Every {@code /tokenize} request body received so far, in order (also when it is 404). */
	public List<JsonObject> tokenizeRequests() {
		return List.copyOf(tokenizeRequests);
	}

	/** Sets the vector returned for each input; the default is a 4-d vector from its hash. */
	public void vectorFor(Function<String, float[]> byInput) {
		this.vectorFor = byInput;
	}

	/** When true, a request with any empty input gets HTTP 400. */
	public void rejectEmptyInput(boolean reject) {
		this.rejectEmptyInput = reject;
	}

	/**
	 * A request with any prompt of more than {@code tokens} tokens gets HTTP 400 with
	 * llama-server's context error; a text prompt has its code points plus the end-of-text token.
	 */
	public void tooLongAbove(int tokens) {
		this.tooLongAbove = tokens;
	}

	/** Whether {@code POST /tokenize} answers; when false it is HTTP 404. */
	public void tokenizeEndpoint(boolean enabled) {
		this.tokenizeEndpoint = enabled;
	}

	/**
	 * When true, {@code /tokenize} speaks vLLM: it needs {@code model} and {@code prompt} (HTTP 400
	 * without them), reads {@code add_special_tokens} (default true), and answers {@code tokens}
	 * with {@code count}.
	 */
	public void vllmTokenize(boolean enabled) {
		this.vllmTokenize = enabled;
	}

	/**
	 * Answers every enabled {@code /tokenize} request with {@code reply} applied to its body. A
	 * null reply gives that request the normal answer; a null {@code reply} restores it for all.
	 */
	public void tokenizeReply(Function<JsonObject, Reply> reply) {
		this.tokenizeReply = reply;
	}

	/** A canned HTTP answer; a negative status drops the connection without answering. */
	public record Reply(int status, String body) {
	}

	/** The context {@code GET /props} reports; empty means HTTP 404. */
	public void contextSize(OptionalInt nCtx) {
		this.contextSize = nCtx;
	}

	/** Runs {@code hook} as each {@code GET /props} arrives, before answering; null for none. */
	public void onProps(Runnable hook) {
		this.onProps = hook;
	}

	/** How many {@code GET /props} requests arrived so far. */
	public int propsRequests() {
		return propsRequests.get();
	}

	/** Answers {@code GET /props} with {@code reply}; null (the default) restores the answer. */
	public void propsReply(Reply reply) {
		this.propsReply = reply;
	}

	/**
	 * When true, {@code GET /props} reports the context as a top-level {@code n_ctx} instead of
	 * inside {@code default_generation_settings}.
	 */
	public void topLevelContext(boolean topLevel) {
		this.topLevelContext = topLevel;
	}

	/**
	 * The {@code max_model_len} every model {@code GET /v1/models} lists carries, as vLLM reports
	 * it; empty (the default) leaves it out.
	 */
	public void maxModelLen(OptionalInt length) {
		this.maxModelLen = length;
	}

	/**
	 * Answers every {@code /v1/embeddings} request with {@code reply} applied to its
	 * {@code Authorization} header (null when none was sent) and body. A null reply gives that
	 * request the normal answer; a null {@code reply} restores it for all.
	 */
	public void embeddingsReply(BiFunction<String, JsonObject, Reply> reply) {
		this.embeddingsReply = reply;
	}

	/** The model ids {@code GET /v1/models} lists; the default is {@code ["m"]}. */
	public void modelsListed(List<String> ids) {
		this.modelsListed = List.copyOf(ids);
	}

	@Override
	public void close() {
		server.stop(0);
		executor.shutdownNow();
	}

	/**
	 * Whether the request's {@code input} is one prompt given as token ids (a non-empty array of
	 * numbers), as llama-server and vLLM accept it.
	 */
	public static boolean isTokenPrompt(JsonObject request) {
		JsonElement input = request.get("input");
		if (input == null || !input.isJsonArray() || input.getAsJsonArray().isEmpty()) {
			return false;
		}
		for (JsonElement element : input.getAsJsonArray()) {
			if (!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isNumber()) {
				return false;
			}
		}
		return true;
	}

	/** The token ids of a {@link #isTokenPrompt token prompt}. */
	public static List<Integer> tokenIds(JsonObject request) {
		if (!isTokenPrompt(request)) {
			throw new IllegalArgumentException("not a token prompt: " + request);
		}
		List<Integer> ids = new ArrayList<>();
		for (JsonElement element : request.getAsJsonArray("input")) {
			ids.add(element.getAsInt());
		}
		return ids;
	}

	/**
	 * The request's {@code input} as a list, whether it was sent as a string or an array of
	 * strings. A {@link #isTokenPrompt token prompt} has no texts; read it with
	 * {@link #tokenIds}.
	 */
	public static List<String> inputs(JsonObject request) {
		if (isTokenPrompt(request)) {
			throw new IllegalArgumentException("a token prompt has no texts: use tokenIds");
		}
		JsonElement input = request.get("input");
		if (input.isJsonArray()) {
			List<String> texts = new ArrayList<>();
			for (JsonElement element : input.getAsJsonArray()) {
				texts.add(element.getAsString());
			}
			return texts;
		}
		return List.of(input.getAsString());
	}

	private void handleModels(HttpExchange exchange) throws IOException {
		exchange.getRequestBody().readAllBytes();
		JsonArray data = new JsonArray();
		for (String id : modelsListed) {
			JsonObject model = new JsonObject();
			model.addProperty("id", id);
			model.addProperty("object", "model");
			OptionalInt length = maxModelLen;
			if (length.isPresent()) {
				model.addProperty("max_model_len", length.getAsInt());
			}
			data.add(model);
		}
		JsonObject root = new JsonObject();
		root.addProperty("object", "list");
		root.add("data", data);
		send(exchange, 200, root.toString());
	}

	private void handleEmbeddings(HttpExchange exchange) throws IOException {
		JsonObject request = JsonParser
				.parseString(new String(exchange.getRequestBody().readAllBytes(),
					StandardCharsets.UTF_8))
				.getAsJsonObject();
		embeddingRequests.add(request);
		BiFunction<String, JsonObject, Reply> reply = embeddingsReply;
		if (reply != null) {
			Reply answer =
				reply.apply(exchange.getRequestHeaders().getFirst("Authorization"), request);
			if (answer != null) {
				send(exchange, answer.status(), answer.body());
				return;
			}
		}
		if (isTokenPrompt(request)) {
			handleTokenPrompt(exchange, tokenIds(request));
			return;
		}
		List<String> texts = inputs(request);
		for (String text : texts) {
			if (rejectEmptyInput && text.isEmpty()) {
				send(exchange, 400, EMPTY_INPUT_BODY);
				return;
			}
			if (text.codePointCount(0, text.length()) + 1 > tooLongAbove) {
				send(exchange, 400, TOO_LARGE_BODY);
				return;
			}
		}
		sendVectors(exchange, texts);
	}

	/** One prompt of token ids: no special tokens are added, each id counts as one token. */
	private void handleTokenPrompt(HttpExchange exchange, List<Integer> ids) {
		if (ids.size() > tooLongAbove) {
			send(exchange, 400, TOO_LARGE_BODY);
			return;
		}
		StringBuilder text = new StringBuilder();
		for (int id : ids) {
			if (id >= 0) {
				text.appendCodePoint(id);
			}
		}
		sendVectors(exchange, List.of(text.toString()));
	}

	/** Answers with one vector per text, from {@link #vectorFor}. */
	private void sendVectors(HttpExchange exchange, List<String> texts) {
		JsonArray data = new JsonArray();
		for (int i = 0; i < texts.size(); i++) {
			JsonArray embedding = new JsonArray();
			for (float value : vectorFor.apply(texts.get(i))) {
				embedding.add(value);
			}
			JsonObject item = new JsonObject();
			item.addProperty("object", "embedding");
			item.addProperty("index", i);
			item.add("embedding", embedding);
			data.add(item);
		}
		JsonObject root = new JsonObject();
		root.addProperty("object", "list");
		root.add("data", data);
		send(exchange, 200, root.toString());
	}

	private void handleTokenize(HttpExchange exchange) throws IOException {
		String body =
			new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
		JsonObject request = JsonParser.parseString(body).getAsJsonObject();
		tokenizeRequests.add(request);
		if (!tokenizeEndpoint) {
			send(exchange, 404, "{\"error\":{\"code\":404,\"message\":\"File Not Found\"}}");
			return;
		}
		Function<JsonObject, Reply> reply = tokenizeReply;
		if (reply != null) {
			Reply answer = reply.apply(request);
			if (answer != null && answer.status() < 0) {
				exchange.close();
				return;
			}
			if (answer != null) {
				send(exchange, answer.status(), answer.body());
				return;
			}
		}
		String content;
		boolean addSpecial;
		if (vllmTokenize) {
			if (!request.has("model") || !request.has("prompt")) {
				send(exchange, 400, "{\"object\":\"error\",\"message\":\"Field required\"," +
					"\"type\":\"BadRequestError\",\"code\":400}");
				return;
			}
			content = request.get("prompt").getAsString();
			addSpecial = !request.has("add_special_tokens") ||
				request.get("add_special_tokens").getAsBoolean();
		}
		else {
			// llama-server ignores unknown keys and tokenizes a missing content as empty.
			content = request.has("content") ? request.get("content").getAsString() : "";
			addSpecial = request.has("add_special") && request.get("add_special").getAsBoolean();
		}
		JsonArray tokens = new JsonArray();
		content.codePoints().forEach(tokens::add);
		if (addSpecial) {
			tokens.add(-1);
		}
		JsonObject root = new JsonObject();
		root.add("tokens", tokens);
		if (vllmTokenize) {
			root.addProperty("count", tokens.size());
		}
		send(exchange, 200, root.toString());
	}

	private void handleProps(HttpExchange exchange) throws IOException {
		exchange.getRequestBody().readAllBytes();
		propsRequests.incrementAndGet();
		Runnable hook = onProps;
		if (hook != null) {
			hook.run();
		}
		Reply reply = propsReply;
		if (reply != null) {
			send(exchange, reply.status(), reply.body());
			return;
		}
		OptionalInt nCtx = contextSize;
		if (nCtx.isEmpty()) {
			send(exchange, 404, "{\"error\":{\"code\":404,\"message\":\"File Not Found\"}}");
			return;
		}
		JsonObject root = new JsonObject();
		if (topLevelContext) {
			root.addProperty("n_ctx", nCtx.getAsInt());
		}
		else {
			JsonObject settings = new JsonObject();
			settings.addProperty("n_ctx", nCtx.getAsInt());
			root.add("default_generation_settings", settings);
		}
		send(exchange, 200, root.toString());
	}

	private static float[] hashVector(String text) {
		Random random = new Random(text.hashCode());
		float[] values = new float[4];
		for (int i = 0; i < values.length; i++) {
			values[i] = 0.1f + random.nextFloat();
		}
		return values;
	}

	private static void send(HttpExchange exchange, int status, String body) {
		try (exchange) {
			byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().set("Content-Type", "application/json");
			exchange.sendResponseHeaders(status, bytes.length);
			exchange.getResponseBody().write(bytes);
		}
		catch (IOException e) {
			throw new UncheckedIOException(e);
		}
	}
}
