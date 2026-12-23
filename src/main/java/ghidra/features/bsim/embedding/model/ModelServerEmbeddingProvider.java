package ghidra.features.bsim.embedding.model;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.ConnectException;
import java.net.ProxySelector;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.google.gson.*;

import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.FingerprintCheckException;
import ghidra.features.bsim.embedding.engine.EngineDefaults;
import ghidra.features.bsim.embedding.engine.EngineEndpoint;
import ghidra.features.bsim.embedding.identity.InputRule;
import ghidra.util.Msg;

/**
 * OpenAI-compatible embedding endpoint provider.
 */
public final class ModelServerEmbeddingProvider implements EmbeddingProvider {

	static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
	static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(300);
	private static final Pattern URL_USERINFO = Pattern.compile("(://)[^\\s/?#<>]*@");
	private static final Pattern BUILTIN_DIAGNOSTIC_ADDRESS = Pattern.compile(
		"\\b(?:([Tt])he (?:embedding )?server at )?(?:https?://)?127\\.0\\.0\\.1:[0-9]+" +
			"(?:/(?:v1(?:/models|/embeddings)?|props|tokenize|health|metrics)(?![\\w.%~]))?");
	/** Per-request limit for the server check; a check makes one attempt per request. */
	static final Duration CHECK_TIMEOUT = Duration.ofSeconds(30);
	/** Per-request limit for asking the server its context ({@link #reportedContext}). */
	static final Duration CONTEXT_TIMEOUT = Duration.ofSeconds(10);
	/** System property: seconds each fingerprint probe attempt may take (1 to 300). */
	public static final String PROBE_TIMEOUT_SECONDS_PROPERTY =
		"ghidra.bsim.embedding.probeTimeoutSeconds";
	/** System property: how many attempts a fingerprint probe makes (1 to 4). */
	public static final String PROBE_ATTEMPTS_PROPERTY = "ghidra.bsim.embedding.probeAttempts";
	public static final int DEFAULT_PROBE_TIMEOUT_SECONDS = 30;
	public static final int DEFAULT_PROBE_ATTEMPTS = 2;
	private static final int MAX_PROBE_TIMEOUT_SECONDS = 300;
	private static final int FIRST_PROBE_TIMEOUT_MULTIPLIER = 4;
	static final String PROBE_INPUT = "int bsim_embedding_probe(void) { return 0; }\n";
	/** The rule the server check sends its probe under. */
	private static final InputRule CHECK_RULE = InputRule.DEFAULT;
	private static final int TRUNCATE_PROMPT_TOKENS = -1;
	private static final String MAX_BATCH_SIZE_PROPERTY = "ghidra.bsim.embedding.maxBatchSize";
	private static final String MAX_BATCH_CHARS_PROPERTY = "ghidra.bsim.embedding.maxBatchChars";
	private static final int DEFAULT_MAX_BATCH_SIZE = 32;
	private static final int MAX_CONFIGURED_BATCH_SIZE = 256;
	private static final int DEFAULT_MAX_BATCH_CHARS = 262_144;
	private static final int MAX_BATCH_TRANSPORT_ATTEMPTS = 2;
	private static final int MAX_SINGLE_TRANSPORT_ATTEMPTS = 4;
	private static final long RETRY_BACKOFF_MILLIS = 500;
	/** Character cuts tried for one over-long input when the server cannot tokenize. */
	private static final int MAX_CHARACTER_CUTS = 4;
	/** Attempts per tokenize call: one transport retry, as for a batch of embeddings. */
	private static final int TOKENIZE_ATTEMPTS = 2;
	/** The most special tokens a server adds to one input (a start and an end token). */
	private static final int MAX_SPECIAL_TOKENS = 2;
	/** Lowercased context-error wordings of llama-server b12651 and vLLM 0.33.0. */
	private static final List<String> TOO_LONG_MARKERS = List.of(
		"exceed_context_size",
		"exceeds the available context size",
		"is larger than the max context size",
		"this model's maximum context length is",
		"longer than the maximum model length",
		"exceeds model's maximum context length");

	/** Built on the first request, so a provider made only to describe a server sends nothing. */
	private volatile HttpClient client;
	private volatile Connection connection;
	private volatile Reconnect reconnect;
	private BuiltinAddress builtinAddress;
	private final String modelId;
	private final int expectedDimension;
	private final int maxBatchChars;
	private final Duration requestTimeout;
	private final boolean singleAttempt;
	private final InputRule inputRule;
	private volatile int activeMaxBatchSize;
	private final AtomicInteger cutInputs = new AtomicInteger();
	/** Set once {@code /tokenize} is known to be unusable: it is not asked again. */
	private volatile boolean tokenizeUnusable;
	/** Set once {@code /tokenize} failed (no answer, 408, 429 or 5xx): it is not asked again. */
	private volatile boolean tokenizeFailed;
	/** The request shape {@code /tokenize} answered with tokens; null until one did. */
	private volatile TokenizeDialect tokenizeDialect;

	@FunctionalInterface
	public interface Reconnect {
		Target reconnect() throws IOException;

		record Target(String serverAddress, ServerAuth auth) {}
	}

	// A request takes one snapshot so the URI and its key always travel together.
	private record Connection(URI modelsUri, URI embeddingsUri, URI tokenizeUri, URI propsUri,
			ServerAuth auth) {
		static Connection of(String address, ServerAuth auth) {
			URI models = normalizeModelsUri(address);
			return new Connection(models, embeddingsUriFor(models), tokenizeUriFor(models),
				serverRootUriFor(models, "/props"), auth == null ? ServerAuth.none() : auth);
		}
	}

	public ModelServerEmbeddingProvider(String serverAddress, String modelId, int expectedDimension,
			ServerAuth auth) {
		this(serverAddress, modelId, expectedDimension, auth, InputRule.DEFAULT);
	}

	/**
	 * @param inputRule how every input is prepared before it is sent
	 */
	public ModelServerEmbeddingProvider(String serverAddress, String modelId, int expectedDimension,
			ServerAuth auth, InputRule inputRule) {
		this(serverAddress, modelId, expectedDimension, auth, inputRule, REQUEST_TIMEOUT, false);
	}

	/** With a request timeout and attempt policy of its own: the server check, and tests. */
	ModelServerEmbeddingProvider(String serverAddress, String modelId,
			int expectedDimension, ServerAuth auth, InputRule inputRule, Duration requestTimeout,
			boolean singleAttempt) {
		this.inputRule = Objects.requireNonNull(inputRule, "inputRule");
		if (modelId == null || modelId.isBlank()) {
			throw new IllegalArgumentException("modelId must not be blank");
		}
		if (expectedDimension < 1) {
			throw new IllegalArgumentException("expectedDimension must be positive");
		}
		this.connection = Connection.of(serverAddress, auth);
		this.modelId = modelId.trim();
		this.expectedDimension = expectedDimension;
		this.activeMaxBatchSize = configuredInt(MAX_BATCH_SIZE_PROPERTY, DEFAULT_MAX_BATCH_SIZE,
			MAX_CONFIGURED_BATCH_SIZE);
		this.maxBatchChars =
			configuredInt(MAX_BATCH_CHARS_PROPERTY, DEFAULT_MAX_BATCH_CHARS, Integer.MAX_VALUE);
		this.requestTimeout = requestTimeout;
		this.singleAttempt = singleAttempt;
	}

	public static ModelServerEmbeddingProvider fromConfig(EmbeddingDatabaseConfig config)
			throws IOException, InterruptedException {
		if (BuiltinAddress.isBuiltin(config.serverAddress())) {
			BuiltinAddress address = BuiltinAddress.parse(config.serverAddress());
			var endpoint = BuiltinEngineResolver.resolve(address, false);
			return forBuiltin(address, endpoint, config.dimension())
				.withReconnect(BuiltinEngineResolver.reconnect(address));
		}
		ServerAuth auth = ServerAuth.forServer(normalizeModelsUri(config.serverAddress()));
		return fromConfig(config, auth);
	}

	/** Creates a provider tied to one resolved built-in engine. */
	public static ModelServerEmbeddingProvider forBuiltin(BuiltinAddress address, EngineEndpoint endpoint,
			int dimension) {
		var provider = new ModelServerEmbeddingProvider(endpoint.baseUri().toString(),
			EngineDefaults.MODEL_ALIAS, dimension, BuiltinEngineResolver.authFor(endpoint),
			InputRule.DEFAULT.withMaxTokens(address.maxTokens()));
		provider.builtinAddress = address;
		return provider;
	}

	public ModelServerEmbeddingProvider withReconnect(Reconnect reconnect) {
		this.reconnect = reconnect;
		return this;
	}

	private static ModelServerEmbeddingProvider fromConfig(EmbeddingDatabaseConfig config,
			ServerAuth auth) throws IOException, InterruptedException {
		if (!config.modelId().isBlank()) {
			return new ModelServerEmbeddingProvider(config.serverAddress(), config.modelId(),
				config.dimension(), auth);
		}
		EmbeddingServerMetadata metadata = discover(config.serverAddress(), "", auth);
		if (metadata.dimension() != config.dimension()) {
			throw new EmbeddingDimensionException("Configured dimension " + config.dimension() +
				" does not match server dimension " + metadata.dimension());
		}
		return new ModelServerEmbeddingProvider(metadata.serverAddress(), metadata.modelId(),
			metadata.dimension(), auth);
	}

	/** Resolves the search provider, including model discovery for databases without a model ID. */
	public static ModelServerEmbeddingProvider forSearch(EmbeddingDatabaseConfig config) {
		return forSearch(config, ModelServerEmbeddingProvider::fromConfig);
	}

	/** Hover uses a running engine and leaves startup to an explicit action. */
	public static ModelServerEmbeddingProvider forHover(EmbeddingDatabaseConfig config, ProviderFactory factory) {
		if (!BuiltinAddress.isBuiltin(config.serverAddress())) {
			return forSearch(config, factory);
		}
		try {
			var address = BuiltinAddress.parse(config.serverAddress());
			return forBuiltin(address, BuiltinEngineResolver.running(address), config.dimension());
		}
		catch (IOException | IllegalArgumentException e) {
			throw builtinSearchFailure(null, ServerAuth.none(), e, false);
		}
	}

	@FunctionalInterface
	public interface ProviderFactory {
		ModelServerEmbeddingProvider create(EmbeddingDatabaseConfig config)
				throws IOException, InterruptedException;
	}

	/** Uses the caller's provider factory with the same safe query failure handling. */
	public static ModelServerEmbeddingProvider forSearch(EmbeddingDatabaseConfig config,
			ProviderFactory factory) {
		try {
			return factory.create(config);
		}
		catch (IOException | InterruptedException | IllegalArgumentException e) {
			if (e instanceof InterruptedException) {
				Thread.currentThread().interrupt();
			}
			URI endpoint = null;
			ServerAuth auth = ServerAuth.none();
			if (BuiltinAddress.isBuiltin(config.serverAddress())) {
				throw builtinSearchFailure(null, auth, e, true);
			}
			try {
				URI models = normalizeModelsUri(config.serverAddress());
				endpoint = e instanceof ServerCheckException check &&
					check.stage() == ServerCheckException.Stage.MODELS ? models : embeddingsUriFor(models);
				auth = ServerAuth.forServer(models);
			}
			catch (IllegalArgumentException unavailable) {
				// A malformed address or unusable auth may have caused the original failure.
			}
			throw searchFailure(endpoint, auth, e);
		}
	}

	private static SearchQueryException builtinSearchFailure(URI endpoint, ServerAuth auth,
			Exception failure, boolean starting) {
		String reason = failure.getMessage();
		if (failure instanceof EmbeddingHttpException http && endpoint != null) {
			String guidance = ServerCheckMessages.httpGuidance(
				ServerCheckException.Stage.EMBEDDINGS, http.statusCode(), endpoint, auth);
			reason = guidance == null ? "The server returned HTTP " + http.statusCode() + "." : guidance;
		}
		if (reason == null || reason.isBlank()) {
			reason = failure instanceof InterruptedException ? "The request was interrupted."
				: failure instanceof ConnectException ? "Connection refused." : "The engine did not answer.";
		}
		String detail = starting && !(failure instanceof FingerprintCheckException)
			? "because the built-in engine could not start. " + reason
			: "using the built-in engine (" + EngineDefaults.MODEL_ALIAS + "). " + reason;
		var result = new SearchQueryException(
			redactBuiltinAddress(redactDiagnostic(endpoint, auth, detail)), List.of(), failure);
		logSearchFailure(endpoint, auth, failure, reason, result);
		return result;
	}

	private static SearchQueryException searchFailure(URI endpoint, ServerAuth auth, Exception e) {
		ServerCheckException check = e instanceof ServerCheckException serverCheck ? serverCheck : null;
		Throwable failure = check != null && check.getCause() != null ? check.getCause() : e;
		String reason = failure instanceof EmbeddingHttpException http ? "HTTP " + http.statusCode()
				: failure.getClass().getSimpleName();
		String target = endpoint == null || endpointAuthority(endpoint).isEmpty()
				? "the configured embedding server"
				: "the embedding server at " + displayEndpoint(endpoint);
		String detail = "using " + target + " (" + reason + ").";
		if (failure instanceof EmbeddingDimensionException) {
			detail += " " + failure.getMessage() + ".";
		}
		else if (failure instanceof EmbeddingHttpException http && endpoint != null) {
			var stage = check == null ? ServerCheckException.Stage.EMBEDDINGS : check.stage();
			String hint = ServerCheckMessages.httpGuidance(stage, http.statusCode(), endpoint, auth);
			if (hint != null) {
				detail += " " + hint;
			}
		}
		else if (check != null) {
			detail += " " + check.explanation();
		}
		List<String> verify = check == null ? List.of() : check.verifyCommands().stream()
				.map(command -> redactDiagnostic(endpoint, auth, command)).toList();
		SearchQueryException result = new SearchQueryException(redactDiagnostic(endpoint, auth, detail),
			verify, e);
		logSearchFailure(endpoint, auth, e, reason, result);
		return result;
	}

	private static void logSearchFailure(URI endpoint, ServerAuth auth, Exception e,
			String reason, SearchQueryException result) {
		// Ghidra sends DEBUG to the log file below the default console threshold.
		StringWriter trace = new StringWriter();
		if (endpoint == null || endpointAuthority(endpoint).isEmpty()) {
			// URI parsing and request validation can quote an entire malformed address.
			Exception sanitized = new IllegalArgumentException(reason);
			sanitized.setStackTrace(e.getStackTrace());
			sanitized.printStackTrace(new PrintWriter(trace));
		}
		else {
			e.printStackTrace(new PrintWriter(trace));
		}
		Msg.debug(ModelServerEmbeddingProvider.class,
			result.getMessage() + "\n" + redactDiagnostic(endpoint, auth, trace.toString()));
	}

	/** URL for diagnostics and verification commands, without credentials. */
	static String displayEndpoint(URI endpoint) {
		return endpoint.getScheme() + "://" + endpointAuthority(endpoint) + endpoint.getRawPath();
	}

	/** Raw authority is available even when Java cannot interpret it as a host and port. */
	static String endpointAuthority(URI endpoint) {
		String authority = endpoint.getRawAuthority();
		return authority == null ? "" : authority.substring(authority.lastIndexOf('@') + 1);
	}

	public static String redactDiagnostic(String text) {
		return redactDiagnostic(null, ServerAuth.none(), text);
	}

	static String redactDiagnostic(URI endpoint, ServerAuth auth, String text) {
		if (text == null) {
			return null;
		}
		String authority = endpoint == null ? null : endpoint.getRawAuthority();
		int at = authority == null ? -1 : authority.lastIndexOf('@');
		String raw = at < 0 ? "" : authority.substring(0, at);
		String decoded = decodeUserInfo(raw);
		if (!raw.isEmpty()) {
			// A decoded credential may contain characters that normally end a URL authority.
			text = text.replace("://" + raw + "@", "://").replace("://" + decoded + "@", "://");
		}
		text = URL_USERINFO.matcher(text).replaceAll("$1");
		List<String> credentials = new ArrayList<>();
		if (!raw.equals(":")) {
			credentials.add(raw);
			credentials.add(decoded);
		}
		for (String part : raw.split(":", 2)) {
			credentials.add(part);
			credentials.add(decodeUserInfo(part));
		}
		String tokens = credentials.stream().filter(token -> !token.isEmpty()).distinct()
				.sorted(Comparator.comparingInt(String::length).reversed())
				.map(Pattern::quote).collect(Collectors.joining("|"));
		if (!tokens.isEmpty()) {
			text = text.replaceAll("(?<![\\p{L}\\p{N}])(?:" + tokens + ")(?![\\p{L}\\p{N}])", "***");
		}
		return auth.redact(text);
	}

	private static String decodeUserInfo(String encoded) {
		return URLDecoder.decode(encoded.replace("+", "%2B"), StandardCharsets.UTF_8);
	}

	/**
	 * Checks the server and returns its metadata. A blank {@code requestedModel} means use the
	 * only listed model; several listed models without a request is a MODELS-stage failure that
	 * carries the offered ids. Each request makes a single attempt limited to
	 * {@link #CHECK_TIMEOUT}.
	 */
	public static EmbeddingServerMetadata discover(String serverAddress, String requestedModel,
			ServerAuth auth) throws IOException, InterruptedException {
		return discover(serverAddress, requestedModel, auth, CHECK_TIMEOUT);
	}

	static EmbeddingServerMetadata discover(String serverAddress, String requestedModel,
			ServerAuth auth, Duration timeout) throws IOException, InterruptedException {
		HttpClient client = auth.isEngineKey() ? EngineHttp.CLIENT : createClient();
		URI modelsUri = normalizeModelsUri(serverAddress);
		URI embeddingsUri = embeddingsUriFor(modelsUri);
		List<String> listed;
		try {
			listed = discoverModelIds(client, modelsUri, auth, timeout);
		}
		catch (IOException e) {
			throw ServerCheckMessages.classify(ServerCheckException.Stage.MODELS, e, modelsUri,
				embeddingsUri, null, auth);
		}
		String requested = requestedModel == null ? "" : requestedModel.trim();
		String modelId;
		if (!requested.isEmpty()) {
			if (!listed.contains(requested)) {
				throw ServerCheckMessages.modelSelection(requested, listed, modelsUri,
					embeddingsUri, auth);
			}
			modelId = requested;
		}
		else if (listed.size() == 1) {
			modelId = listed.get(0);
		}
		else {
			throw ServerCheckMessages.modelSelection("", listed, modelsUri, embeddingsUri, auth);
		}
		ModelServerEmbeddingProvider provider =
			new ModelServerEmbeddingProvider(modelsUri.toString(), modelId, 1, auth, CHECK_RULE,
				timeout, true);
		try {
			EmbeddingVector probe = provider.embedText(PROBE_INPUT, false);
			return new EmbeddingServerMetadata(modelsUri.toString(), modelId, probe.dimension());
		}
		catch (IOException e) {
			throw ServerCheckMessages.classify(ServerCheckException.Stage.EMBEDDINGS, e,
				modelsUri, embeddingsUri, modelId, auth);
		}
	}

	/** Whether this provider has built its HTTP client (it does on the first request); tests. */
	boolean hasClient() {
		return client != null;
	}

	/** The HTTP client, built on first use. */
	private HttpClient client(ServerAuth auth) {
		if (auth.isEngineKey()) {
			return EngineHttp.CLIENT;
		}
		HttpClient built = client;
		if (built == null) {
			synchronized (this) {
				built = client;
				if (built == null) {
					built = createClient();
					client = built;
				}
			}
		}
		return built;
	}

	/** How this provider prepares every input before sending it. */
	public InputRule inputRule() {
		return inputRule;
	}

	/** The normalized models URI this provider talks to. */
	public String serverAddress() {
		return connection.modelsUri().toString();
	}

	/** Whether this provider resolves a built-in engine configuration. */
	public boolean isBuiltin() {
		return builtinAddress != null;
	}

	public String modelId() {
		return modelId;
	}

	/**
	 * Tells this provider's API key apart from others without revealing it: see
	 * {@link ServerAuth#keyIdentity()}.
	 */
	public String keyIdentity() {
		return connection.auth().keyIdentity();
	}

	/**
	 * Removes credentials and internal engine addresses from messages built from server answers.
	 */
	public String redact(String text) {
		Connection target = connection;
		String safe = redactDiagnostic(target.modelsUri(), target.auth(), text);
		return safe != null && isBuiltin() ? redactBuiltinAddress(safe) : safe;
	}

	private static String redactBuiltinAddress(String text) {
		return BUILTIN_DIAGNOSTIC_ADDRESS.matcher(text).replaceAll(match ->
			"T".equals(match.group(1)) ? "The built-in engine" : "the built-in engine");
	}

	/**
	 * Embeds the fingerprint probes as they are: each trimmed under this provider's input rule,
	 * all in one request (whatever the batch size limits), with no dimension check and no
	 * normalization, so the values are the server's own. A short probe needs no token cap.
	 *
	 * <p>
	 * The probe has limits of its own, shorter than an ingest request's: each attempt may take
	 * {@value #DEFAULT_PROBE_TIMEOUT_SECONDS} s ({@link #PROBE_TIMEOUT_SECONDS_PROPERTY}, 1 to
	 * 300), and never longer than this provider's own request limit; a transport fault, timeout,
	 * 408, 429 or 5xx is tried again after a pause of 0.5 s per attempt made
	 * ({@value #DEFAULT_PROBE_ATTEMPTS} attempts in all, {@link #PROBE_ATTEMPTS_PROPERTY}, 1 to
	 * 4). A provider made for the server check makes one. At the defaults a hung server holds the
	 * probe about 60.5 s; connecting, limited to 10 s per attempt, can add to that.
	 *
	 * @param probes the probe texts, in order; not empty
	 * @return one vector per probe, in probe order, as the server sent it
	 * @throws IOException if the server fails or answers with another number of vectors
	 * @throws InterruptedException if interrupted while waiting for the server
	 */
	public float[][] embedProbeVectors(List<String> probes)
			throws IOException, InterruptedException {
		return embedProbeVectors(probes, false);
	}

	/** Gives the first built-in probe one longer retry after a response timeout. */
	public float[][] embedProbeVectors(List<String> probes, boolean firstBuiltinProbe)
			throws IOException, InterruptedException {
		List<String> texts = new ArrayList<>(probes.size());
		for (String probe : probes) {
			texts.add(prepare(inputRule, probe));
		}
		int attempts = singleAttempt ? 1 : configuredInt(PROBE_ATTEMPTS_PROPERTY,
			DEFAULT_PROBE_ATTEMPTS, MAX_SINGLE_TRANSPORT_ATTEMPTS);
		Duration limit = Duration.ofSeconds(configuredInt(PROBE_TIMEOUT_SECONDS_PROPERTY,
			DEFAULT_PROBE_TIMEOUT_SECONDS, MAX_PROBE_TIMEOUT_SECONDS));
		Duration timeout = limit.compareTo(requestTimeout) <= 0 ? limit : requestTimeout;
		Duration longerLimit = timeout.multipliedBy(FIRST_PROBE_TIMEOUT_MULTIPLIER);
		Duration retryTimeout = longerLimit.compareTo(requestTimeout) <= 0
			? longerLimit : requestTimeout;
		String body = buildEmbeddingRequestBody(modelId, texts);
		List<float[]> vectors = withConnection(target -> postWithRetries(body,
			attempts, timeout, firstBuiltinProbe ? retryTimeout : timeout, target, response -> {
				List<float[]> parsed = parseRawEmbeddings(response);
				requireCount(parsed.size(), texts.size());
				return parsed;
			}));
		return vectors.toArray(new float[0][]);
	}

	/**
	 * The context, in tokens, the server says it gives each request: see {@link #askContext}.
	 *
	 * @return the context, or empty when the server does not say or cannot be asked; never fails
	 *         (an interrupt leaves the thread's interrupt flag set)
	 */
	public OptionalInt reportedContext() {
		try {
			return askContext().tokens();
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			return OptionalInt.empty();
		}
	}

	/**
	 * What the server says about the context it gives each request.
	 *
	 * @param tokens the context, when the server says
	 * @param definite true when the answer will not change by asking again: the server gave the
	 *            context, or answered without one (a 4xx other than 408 and 429, or a body
	 *            without it); false when a request got no answer, timed out, or got a 408, 429 or
	 *            5xx
	 */
	public record ReportedContext(OptionalInt tokens, boolean definite) {
	}

	/**
	 * Asks the server its context: llama.cpp's {@code GET /props}
	 * ({@code default_generation_settings.n_ctx}, else a top-level {@code n_ctx}), else the
	 * {@code max_model_len} vLLM lists in {@code GET /v1/models} for this provider's model. Each
	 * request waits at most {@link #CONTEXT_TIMEOUT}, so this takes at most about 20 s. Nothing
	 * is logged and nothing fails but an interrupt.
	 *
	 * @return the context and whether the answer is definite
	 * @throws InterruptedException if interrupted while waiting for the server
	 */
	public ReportedContext askContext() throws InterruptedException {
		Fetched props = getJson(Connection::propsUri);
		OptionalInt nCtx = OptionalInt.empty();
		if (props.json() != null) {
			JsonElement settings = props.json().get("default_generation_settings");
			nCtx = settings != null && settings.isJsonObject()
					? positiveInt(settings.getAsJsonObject().get("n_ctx"))
					: OptionalInt.empty();
			if (nCtx.isEmpty()) {
				nCtx = positiveInt(props.json().get("n_ctx"));
			}
		}
		if (nCtx.isPresent()) {
			return new ReportedContext(nCtx, true);
		}
		Fetched models = getJson(Connection::modelsUri);
		OptionalInt listed = listedMaxModelLen(models.json());
		if (listed.isPresent()) {
			return new ReportedContext(listed, true);
		}
		return new ReportedContext(OptionalInt.empty(), !props.failed() && !models.failed());
	}

	/** The {@code max_model_len} a model list gives this provider's model, else empty. */
	private OptionalInt listedMaxModelLen(JsonObject models) {
		JsonElement data = models == null ? null : models.get("data");
		if (data == null || !data.isJsonArray()) {
			return OptionalInt.empty();
		}
		for (JsonElement entry : data.getAsJsonArray()) {
			if (!entry.isJsonObject()) {
				continue;
			}
			JsonObject model = entry.getAsJsonObject();
			JsonElement id = model.get("id");
			if (isString(id) && id.getAsString().equals(modelId)) {
				return positiveInt(model.get("max_model_len"));
			}
		}
		return OptionalInt.empty();
	}

	/**
	 * One {@code GET}: its JSON object, or null; {@code failed} when it got no answer, timed out,
	 * or got a 408, 429 or 5xx, so asking again may give another answer.
	 */
	private record Fetched(JsonObject json, boolean failed) {
	}

	/** {@code GET uri} as a JSON object (nothing is logged). */
	private Fetched getJson(Function<Connection, URI> endpoint)
			throws InterruptedException {
		try {
			return withConnection(target -> getJson(endpoint.apply(target), target.auth()));
		}
		catch (IOException e) {
			return new Fetched(null, true);
		}
	}

	private Fetched getJson(URI uri, ServerAuth auth) throws IOException, InterruptedException {
		try {
			HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
					.version(HttpClient.Version.HTTP_1_1)
					.timeout(CONTEXT_TIMEOUT)
					.header("Accept", "application/json")
					.GET();
			auth.apply(builder);
			auth.checkConnection(uri);
			HttpResponse<String> response = client(auth).send(builder.build(), HttpResponse.BodyHandlers.ofString());
			int status = response.statusCode();
			if (status < 200 || status >= 300) {
				boolean failed =
					status == 408 || status == 429 || isTransientServerError(status);
				return new Fetched(null, failed);
			}
			try {
				return new Fetched(parseObject(response.body(), uri.toString()), false);
			}
			catch (IOException e) {
				return new Fetched(null, false);
			}
		}
		catch (IllegalArgumentException e) {
			// A key that cannot be sent: asking again gives the same.
			return new Fetched(null, false);
		}
	}

	/** A whole number above 0, else empty. */
	private static OptionalInt positiveInt(JsonElement element) {
		if (element == null || !element.isJsonPrimitive() ||
			!element.getAsJsonPrimitive().isNumber()) {
			return OptionalInt.empty();
		}
		try {
			int value = element.getAsJsonPrimitive().getAsBigDecimal().intValueExact();
			return value > 0 ? OptionalInt.of(value) : OptionalInt.empty();
		}
		catch (ArithmeticException | NumberFormatException e) {
			return OptionalInt.empty();
		}
	}

	/**
	 * How many inputs this provider has cut to fit the server since it was created. Each cut input
	 * counts once, and only when its cut form was embedded.
	 */
	public int cutInputCount() {
		return cutInputs.get();
	}

	@Override
	public EmbeddingVector embed(BsimLikeFunction function, EmbeddingPurpose purpose) {
		try {
			return embedText(function.body(), true);
		}
		catch (IOException e) {
			if (builtinAddress != null && purpose == EmbeddingPurpose.QUERY) {
				throw queryFailure(e);
			}
			throw new IllegalStateException("Embedding server request failed", e);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			if (builtinAddress != null && purpose == EmbeddingPurpose.QUERY) {
				throw queryFailure(e);
			}
			throw new IllegalStateException("Embedding server request interrupted", e);
		}
	}

	@Override
	public List<EmbeddingVector> embedAll(List<BsimLikeFunction> functions,
			EmbeddingPurpose purpose) {
		if (functions.isEmpty()) {
			return List.of();
		}
		List<String> texts = new ArrayList<>(functions.size());
		for (BsimLikeFunction function : functions) {
			texts.add(function.body());
		}
		try {
			return embedTexts(texts, true);
		}
		catch (IOException e) {
			if (purpose == EmbeddingPurpose.QUERY) {
				throw queryFailure(e);
			}
			throw new IllegalStateException("Embedding server request failed", e);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			if (purpose == EmbeddingPurpose.QUERY) {
				throw queryFailure(e);
			}
			throw new IllegalStateException("Embedding server request interrupted", e);
		}
		catch (IllegalArgumentException e) {
			if (purpose == EmbeddingPurpose.QUERY) {
				throw queryFailure(e);
			}
			throw e;
		}
	}

	private SearchQueryException queryFailure(Exception e) {
		Connection target = connection;
		if (builtinAddress != null) {
			return builtinSearchFailure(target.embeddingsUri(), target.auth(), e, false);
		}
		return searchFailure(target.embeddingsUri(), target.auth(), e);
	}

	private EmbeddingVector embedText(String text, boolean checkDimension)
			throws IOException, InterruptedException {
		return embedTexts(List.of(text), checkDimension).get(0);
	}

	/** The probe text exactly as the server check sends it. */
	static String preparedProbe() {
		return prepare(CHECK_RULE, PROBE_INPUT);
	}

	/**
	 * The one definition of what is sent for {@code text} under {@code rule}, shared by the
	 * request funnel and the server check's repro command.
	 */
	private static String prepare(InputRule rule, String text) {
		return rule.trimInput(text);
	}

	/**
	 * The single funnel for every text sent to the server ({@link #embed}, {@link #embedAll} and
	 * the {@link #discover} probe): each text is prepared under this provider's input rule first,
	 * so batching measures and the server receives exactly what the model was trained on. A text
	 * that trims to {@code ""} is still sent.
	 *
	 * <p>
	 * A text that {@link #mayExceedCap may exceed the cap} is sent on its own through
	 * {@link #embedLong}. That path cuts an over-cap input before sending when it can establish
	 * the token count. After a transient tokenizer failure it first sends the prepared text and
	 * cuts it if the embedding server rejects it as too long. Shorter texts are batched.
	 */
	private List<EmbeddingVector> embedTexts(List<String> raw, boolean checkDimension)
			throws IOException, InterruptedException {
		List<String> texts = new ArrayList<>(raw.size());
		boolean[] mayExceed = new boolean[raw.size()];
		for (String text : raw) {
			String prepared = prepare(inputRule, text);
			mayExceed[texts.size()] = mayExceedCap(prepared);
			texts.add(prepared);
		}
		List<EmbeddingVector> vectors = new ArrayList<>(texts.size());
		int offset = 0;
		while (offset < texts.size()) {
			if (mayExceed[offset]) {
				vectors.add(embedLong(texts.get(offset), checkDimension, new ReconnectAttempt()));
				offset++;
				continue;
			}
			int requested = Math.min(activeMaxBatchSize, texts.size() - offset);
			int run = 1;
			while (run < requested && !mayExceed[offset + run]) {
				run++;
			}
			int count = batchCountWithinCharBudget(texts, offset, run);
			vectors.addAll(embedTextBatchAdaptive(texts.subList(offset, offset + count),
				checkDimension, new ReconnectAttempt()));
			offset += count;
		}
		return vectors;
	}

	/**
	 * The most bytes {@link #boundBytes} may measure for a text that surely fits the cap:
	 * {@code maxTokens} minus room for {@value #MAX_SPECIAL_TOKENS} special tokens.
	 */
	private long byteBound() {
		return (long) inputRule.maxTokens() - MAX_SPECIAL_TOKENS;
	}

	/** Whether {@code text} could have more tokens than the cap: see {@link #boundBytes}. */
	private boolean mayExceedCap(String text) {
		long bound = byteBound();
		// UTF-8 never has fewer bytes than UTF-16 has chars, so such a text needs no count.
		return text.length() > bound || boundBytes(text) > bound;
	}

	/**
	 * The UTF-8 length the cap's byte bound applies to. A byte-level BPE token covers at least one
	 * UTF-8 byte of the text it tokenizes, so a text of at most {@link #byteBound} bytes has at
	 * most {@code maxTokens} tokens with its special tokens. Servers that apply the model's NFC
	 * normalizer first (vLLM, through the tokenizer's {@code "normalizer": {"type": "NFC"}})
	 * tokenize the NFC form, which can be longer (U+FB2C, 3 bytes, becomes 6), while llama-server
	 * tokenizes the text as it is. So this is the larger of the two lengths; the NFC form is only
	 * computed for a text that is not already NFC.
	 */
	static long boundBytes(String text) {
		long bytes = utf8Length(text);
		if (Normalizer.isNormalized(text, Normalizer.Form.NFC)) {
			return bytes;
		}
		return Math.max(bytes, utf8Length(Normalizer.normalize(text, Normalizer.Form.NFC)));
	}

	private static long utf8Length(String text) {
		long bytes = 0;
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			if (c < 0x80) {
				bytes += 1;
			}
			else if (c < 0x800) {
				bytes += 2;
			}
			else if (Character.isHighSurrogate(c) && i + 1 < text.length() &&
				Character.isLowSurrogate(text.charAt(i + 1))) {
				bytes += 4;
				i++;
			}
			else {
				bytes += 3;
			}
		}
		return bytes;
	}

	private List<EmbeddingVector> embedTextBatchAdaptive(List<String> texts, boolean checkDimension,
			ReconnectAttempt attempt)
			throws IOException, InterruptedException {
		try {
			return embedTextBatchWithRetries(texts, checkDimension, attempt);
		}
		catch (IOException e) {
			boolean tooLong = isInputTooLong(e);
			boolean batchSizeRejection = !tooLong && isBatchSizeRejection(e);
			if (tooLong && texts.size() == 1) {
				return List.of(embedRejected(texts.get(0), null, checkDimension, attempt));
			}
			if (texts.size() <= 1 || e instanceof ReconnectFailure ||
				e instanceof ServerAuth.EngineUnavailableException ||
				(attempt.used && isConnectionFailure(e)) ||
				(!batchSizeRejection && !canRetryWithSmallerBatch(e))) {
				throw e;
			}
			int midpoint = texts.size() / 2;
			if (batchSizeRejection) {
				activeMaxBatchSize = Math.max(1, Math.min(activeMaxBatchSize, midpoint));
			}
			List<EmbeddingVector> vectors = new ArrayList<>(texts.size());
			vectors.addAll(embedTextBatchAdaptive(texts.subList(0, midpoint), checkDimension, attempt));
			vectors.addAll(embedTextBatchAdaptive(texts.subList(midpoint, texts.size()),
				checkDimension, attempt));
			return vectors;
		}
	}

	/**
	 * Embeds a text that {@link #mayExceedCap may exceed the cap}, before the server has seen it.
	 * The server's {@code /tokenize} counts its tokens: over the cap, it is
	 * {@link #embedTokenCut cut by tokens}; within, it is sent as it is. When the server's
	 * {@code /tokenize} is missing, refused or gives no usable tokens, it is
	 * {@link #embedCharacterCut cut to the byte bound}. When {@code /tokenize} failed (no answer,
	 * 408, 429 or 5xx), the text may well fit, so it is sent as it is and cut only if the server
	 * rejects it as too long.
	 */
	private EmbeddingVector embedLong(String text, boolean checkDimension, ReconnectAttempt attempt)
			throws IOException, InterruptedException {
		ServerTokens tokens = tokenizeBoth(text, attempt);
		if (tokens == null && !tokenizeFailed) {
			return embedCharacterCut(text, checkDimension, attempt);
		}
		if (tokens != null && tokens.withSpecial().size() > inputRule.maxTokens()) {
			return embedTokenCut(text, tokens, checkDimension, attempt);
		}
		try {
			return embedTextBatchWithRetries(List.of(text), checkDimension, attempt).get(0);
		}
		catch (IOException e) {
			if (!isInputTooLong(e)) {
				throw e;
			}
			return embedRejected(text, tokens, checkDimension, attempt);
		}
	}

	/**
	 * Embeds one text the server rejected as longer than its context. If its server tokens
	 * ({@code known}, or asked for now) put it over the cap, it is {@link #embedTokenCut cut by
	 * tokens}; if within, the server's context is below the cap and the call fails saying so.
	 * When the server cannot tokenize it usably, it is {@link #embedCharacterCut cut by
	 * characters}.
	 *
	 * @param known the text's server tokens when they were already asked for, else null
	 */
	private EmbeddingVector embedRejected(String text, ServerTokens known,
			boolean checkDimension, ReconnectAttempt attempt) throws IOException, InterruptedException {
		int maxTokens = inputRule.maxTokens();
		ServerTokens tokens = known != null ? known : tokenizeBoth(text, attempt);
		if (tokens == null) {
			return embedCharacterCut(text, checkDimension, attempt);
		}
		if (tokens.withSpecial().size() <= maxTokens) {
			throw new IOException("Input of " + tokens.withSpecial().size() +
				" tokens is within the " + maxTokens + "-token cap, but the server rejects it as " +
				"too long: its context is smaller than the cap. Give it a context of at least " +
				(maxTokens + 1) + " tokens (llama-server -c " + (maxTokens + 1) + ").");
		}
		return embedTokenCut(text, tokens, checkDimension, attempt);
	}

	/**
	 * Sends {@code text} cut to the cap by its server tokens: the special tokens (the end-of-text
	 * token above all) and as many leading content tokens as fit, as one token-id prompt, to which
	 * the server adds nothing. Tokens that {@link #cutTokens} cannot use fall back to
	 * {@link #embedCharacterCut}.
	 */
	private EmbeddingVector embedTokenCut(String text, ServerTokens tokens,
			boolean checkDimension, ReconnectAttempt attempt) throws IOException, InterruptedException {
		List<Integer> cut;
		try {
			cut = cutTokens(tokens.withSpecial(), tokens.plain(), inputRule.maxTokens());
		}
		catch (IllegalArgumentException e) {
			return embedCharacterCut(text, checkDimension, attempt);
		}
		try {
			EmbeddingVector vector = postWithRetries(buildTokenEmbeddingRequestBody(modelId, cut),
				1, checkDimension, attempt).get(0);
			recordCut(cut.size() + " tokens");
			return vector;
		}
		catch (IOException e) {
			if (!isInputTooLong(e)) {
				throw e;
			}
			throw new IOException("Input of " + tokens.withSpecial().size() +
				" tokens is longer than the server accepts after cutting to " + cut.size() +
				" tokens", e);
		}
	}

	/**
	 * Sends a prefix of {@code text} when its tokens are unknown: first the longest prefix whose
	 * {@link #boundBytes} are within the {@link #byteBound} (so it fits the cap on any byte-level
	 * BPE server), or three quarters of the text if that is the whole text (a server whose
	 * context is below the cap rejected it); then, while the server rejects it as too long, three
	 * quarters of the last cut, at most {@value #MAX_CHARACTER_CUTS} cuts in all. An input that
	 * cannot be made to fit fails the call; it is never dropped.
	 */
	private EmbeddingVector embedCharacterCut(String text, boolean checkDimension,
			ReconnectAttempt reconnectAttempt)
			throws IOException, InterruptedException {
		int length = text.codePointCount(0, text.length());
		int keep = longestPrefixWithinBound(text, length);
		if (keep == length) {
			// The whole text is within the bound: cutting to it would resend the same text.
			keep = keep * 3 / 4;
		}
		int lastTried = length;
		for (int attempt = 1; attempt <= MAX_CHARACTER_CUTS && keep >= 1; attempt++) {
			String cut = prefix(text, keep);
			try {
				EmbeddingVector vector = postWithRetries(
					buildEmbeddingRequestBody(modelId, List.of(cut)), 1, checkDimension,
					reconnectAttempt).get(0);
				recordCut(keep + " characters");
				return vector;
			}
			catch (IOException e) {
				if (!isInputTooLong(e)) {
					throw e;
				}
			}
			lastTried = keep;
			keep = keep * 3 / 4;
		}
		throw new IOException("Input of " + length +
			" characters is longer than the server accepts after cutting to " + lastTried +
			" characters");
	}

	/** The most code points of {@code text} whose prefix has {@link #boundBytes} within bound. */
	private int longestPrefixWithinBound(String text, int length) {
		long bound = byteBound();
		int low = 0;
		// Every code point is at least one byte, so no longer prefix can be within the bound.
		int high = (int) Math.min(length, bound);
		while (low < high) {
			int mid = (int) (((long) low + high + 1) / 2);
			if (boundBytes(prefix(text, mid)) <= bound) {
				low = mid;
			}
			else {
				high = mid - 1;
			}
		}
		return low;
	}

	private static String prefix(String text, int codePoints) {
		return text.substring(0, text.offsetByCodePoints(0, codePoints));
	}

	private void recordCut(String cutTo) {
		int total = cutInputs.incrementAndGet();
		Msg.info(this, "Cut 1 embedding input to " + cutTo + " to fit the token cap (" + total +
			(total == 1 ? " input" : " inputs") + " cut so far)");
	}

	/** One text's server tokens, with and without the special tokens the server adds. */
	private record ServerTokens(List<Integer> withSpecial, List<Integer> plain) {
	}

	/** Both tokenizations of {@code text}, or null when the server cannot tokenize it usably. */
	private ServerTokens tokenizeBoth(String text, ReconnectAttempt attempt)
			throws IOException, InterruptedException {
		List<Integer> withSpecial = tokenize(text, true, attempt);
		if (withSpecial == null) {
			return null;
		}
		List<Integer> plain = tokenize(text, false, attempt);
		return plain == null ? null : new ServerTokens(withSpecial, plain);
	}

	/** The request shape a server's {@code /tokenize} reads. */
	private enum TokenizeDialect {
		/** {@code {"model", "content", "add_special"}}, answering {@code {"tokens"}}. */
		LLAMA_CPP,
		/** {@code {"model", "prompt", "add_special_tokens"}}, answering {@code {"tokens"}}. */
		VLLM
	}

	/**
	 * The server's tokens for {@code text} from {@code POST /tokenize}, or null when it cannot give
	 * them usably. A failed restart or a rejected launcher generation aborts the request.
	 *
	 * <p>
	 * The text is sent once per request. Until a server has answered with tokens, llama.cpp's body
	 * is tried first and vLLM's after a 400 or 422; the dialect that answered is used from then on.
	 * For the rest of this provider's session, a 401, 403, 404, 405 or 501, or a 400 or 422 to
	 * both bodies, marks {@code /tokenize} unusable, and no answer (a timeout or transport fault,
	 * a timeout not retried), a 408, 429 or 5xx after one retry marks it failed; either is logged
	 * once, with the status only. Any other answer (another 4xx, or no non-empty {@code tokens}
	 * array of whole numbers) counts for this text only and is logged.
	 */
	private List<Integer> tokenize(String text, boolean addSpecial, ReconnectAttempt attempt)
			throws IOException, InterruptedException {
		if (tokenizeUnusable || tokenizeFailed) {
			return null;
		}
		TokenizeDialect known = tokenizeDialect;
		if (known != null) {
			return settle(tokenizeAs(known, text, addSpecial, attempt));
		}
		TokenizeAnswer llama = tokenizeAs(TokenizeDialect.LLAMA_CPP, text, addSpecial, attempt);
		if (llama.tokens() != null) {
			tokenizeDialect = TokenizeDialect.LLAMA_CPP;
			return llama.tokens();
		}
		if (!isWrongShape(llama.status())) {
			return settle(llama);
		}
		TokenizeAnswer vllm = tokenizeAs(TokenizeDialect.VLLM, text, addSpecial, attempt);
		if (vllm.tokens() != null) {
			tokenizeDialect = TokenizeDialect.VLLM;
			return vllm.tokens();
		}
		if (isWrongShape(vllm.status())) {
			markUnusable(llama.problem() + " to llama.cpp's request and " + vllm.problem() +
				" to vLLM's");
			return null;
		}
		return settle(vllm);
	}

	private static boolean isWrongShape(int status) {
		return status == 400 || status == 422;
	}

	/** {@code answer}'s tokens, or null after recording why there are none. */
	private List<Integer> settle(TokenizeAnswer answer) {
		if (answer.tokens() != null) {
			return answer.tokens();
		}
		int status = answer.status();
		if (status == 401 || status == 403 || status == 404 || status == 405 || status == 501) {
			markUnusable(answer.problem());
		}
		else if (status == 0 || status == 408 || status == 429 || isTransientServerError(status)) {
			if (!tokenizeFailed) {
				tokenizeFailed = true;
				Msg.warn(this, "The embedding server's /tokenize failed (" + answer.problem() +
					"). For the rest of this session, long inputs are sent as they are and cut " +
					"only if the server rejects them as too long.");
			}
		}
		else {
			Msg.warn(this, "The embedding server's /tokenize gave no usable tokens for one " +
				"input (" + answer.problem() + "); it is cut to " + byteBound() + " UTF-8 bytes.");
		}
		return null;
	}

	private void markUnusable(String problem) {
		if (!tokenizeUnusable) {
			tokenizeUnusable = true;
			Msg.warn(this, "The embedding server's /tokenize is not usable (" + problem +
				"). For the rest of this session, inputs that may exceed the " +
				inputRule.maxTokens() + "-token cap are cut to " + byteBound() + " UTF-8 bytes.");
		}
	}

	/**
	 * One tokenize answer: its HTTP status (0 when none came), its usable tokens or null, and what
	 * went wrong, for the log (a status or an exception class, never a body or message).
	 */
	private record TokenizeAnswer(int status, List<Integer> tokens, String problem) {
		static TokenizeAnswer noAnswer(IOException failure) {
			return new TokenizeAnswer(0, null, "no answer: " + failure.getClass().getSimpleName());
		}
	}

	private TokenizeAnswer tokenizeAs(TokenizeDialect dialect, String text, boolean addSpecial,
			ReconnectAttempt attempt) throws IOException, InterruptedException {
		JsonObject body = new JsonObject();
		if (dialect == TokenizeDialect.LLAMA_CPP) {
			// llama-server ignores "model"; a model-routing proxy in front of it may need it.
			body.addProperty("model", modelId);
			body.addProperty("content", text);
			body.addProperty("add_special", addSpecial);
		}
		else {
			body.addProperty("model", modelId);
			body.addProperty("prompt", text);
			body.addProperty("add_special_tokens", addSpecial);
		}
		try {
			return withConnection(attempt, target -> postTokenize(target, body.toString()));
		}
		catch (ServerAuth.EngineUnavailableException | ReconnectFailure e) {
			throw e;
		}
		catch (IOException e) {
			return TokenizeAnswer.noAnswer(e);
		}
	}

	private TokenizeAnswer postTokenize(Connection target, String body)
			throws IOException, InterruptedException {
		ServerAuth auth = target.auth();
		HttpRequest.Builder builder = HttpRequest.newBuilder(target.tokenizeUri())
				.version(HttpClient.Version.HTTP_1_1)
				.timeout(requestTimeout)
				.header("Content-Type", "application/json")
				.header("Accept", "application/json")
				.POST(HttpRequest.BodyPublishers.ofString(body));
		auth.apply(builder);
		HttpRequest request = builder.build();
		int maxAttempts = singleAttempt ? 1 : TOKENIZE_ATTEMPTS;
		for (int attempt = 1;; attempt++) {
			int status;
			String responseBody;
			try {
				auth.checkConnection(target.tokenizeUri());
				HttpResponse<String> response =
					client(auth).send(request, HttpResponse.BodyHandlers.ofString());
				status = response.statusCode();
				responseBody = response.body();
			}
			catch (IOException e) {
				// No retry after a timeout: a hanging /tokenize costs one timeout, then is
				// remembered.
				if (attempt < maxAttempts && !(e instanceof HttpTimeoutException) &&
					canRetrySameBatch(e)) {
					Thread.sleep(RETRY_BACKOFF_MILLIS * attempt);
					continue;
				}
				if (e instanceof ServerAuth.EngineUnavailableException ||
					((reconnect != null || builtinAddress != null) && isConnectionFailure(e))) {
					throw e;
				}
				return TokenizeAnswer.noAnswer(e);
			}
			boolean transientStatus =
				status == 408 || status == 429 || isTransientServerError(status);
			if (transientStatus && attempt < maxAttempts) {
				Thread.sleep(RETRY_BACKOFF_MILLIS * attempt);
				continue;
			}
			boolean ok = status >= 200 && status < 300;
			List<Integer> tokens = ok ? parseTokens(responseBody) : null;
			return new TokenizeAnswer(status, tokens,
				"HTTP " + status + (ok && tokens == null ? " without usable tokens" : ""));
		}
	}

	/** The {@code tokens} of a tokenize answer, or null when there are none usable. */
	private static List<Integer> parseTokens(String body) {
		JsonElement tokens;
		try {
			tokens = parseObject(body, "tokenize response").get("tokens");
		}
		catch (IOException e) {
			return null;
		}
		if (tokens == null || !tokens.isJsonArray() || tokens.getAsJsonArray().isEmpty()) {
			return null;
		}
		List<Integer> ids = new ArrayList<>(tokens.getAsJsonArray().size());
		for (JsonElement token : tokens.getAsJsonArray()) {
			if (!token.isJsonPrimitive() || !token.getAsJsonPrimitive().isNumber()) {
				return null;
			}
			try {
				ids.add(token.getAsJsonPrimitive().getAsBigDecimal().intValueExact());
			}
			catch (ArithmeticException | NumberFormatException e) {
				return null;
			}
		}
		return ids;
	}

	/**
	 * Cuts a tokenized input to {@code maxTokens}, keeping its special tokens. {@code withSpecial}
	 * is {@code plain} with the special tokens the server adds around it (none or one before,
	 * any number after); the result keeps those, and between them the first {@code plain} tokens
	 * that fit. This is the reference tokenizer's {@code truncation="longest_first"}, which keeps
	 * the end-of-text token. An input within the cap comes back unchanged.
	 *
	 * @param withSpecial the server's tokens with its special tokens added
	 * @param plain the server's tokens without special tokens
	 * @param maxTokens the cap
	 * @return at most {@code maxTokens} tokens
	 * @throws IllegalArgumentException if {@code plain} is not inside {@code withSpecial} at
	 *             position 0 or 1, or the special tokens leave no room for content
	 */
	public static List<Integer> cutTokens(List<Integer> withSpecial, List<Integer> plain,
			int maxTokens) {
		int lead = leadingSpecialCount(withSpecial, plain);
		int trail = withSpecial.size() - lead - plain.size();
		int room = maxTokens - lead - trail;
		if (room < 1) {
			throw new IllegalArgumentException("a cap of " + maxTokens +
				" tokens leaves no room next to " + (lead + trail) + " special tokens");
		}
		List<Integer> cut = new ArrayList<>(Math.min(withSpecial.size(), maxTokens));
		cut.addAll(withSpecial.subList(0, lead));
		cut.addAll(plain.subList(0, Math.min(room, plain.size())));
		cut.addAll(withSpecial.subList(withSpecial.size() - trail, withSpecial.size()));
		return List.copyOf(cut);
	}

	private static int leadingSpecialCount(List<Integer> withSpecial, List<Integer> plain) {
		for (int lead = 0; lead <= 1; lead++) {
			if (withSpecial.size() >= lead + plain.size() &&
				withSpecial.subList(lead, lead + plain.size()).equals(plain)) {
				return lead;
			}
		}
		throw new IllegalArgumentException(
			"the tokens with special tokens do not contain the tokens without them");
	}

	private List<EmbeddingVector> embedTextBatchWithRetries(List<String> texts, boolean checkDimension,
			ReconnectAttempt attempt)
			throws IOException, InterruptedException {
		return postWithRetries(buildEmbeddingRequestBody(modelId, texts), texts.size(),
			checkDimension, attempt);
	}

	/** Posts one request body for {@code inputCount} inputs, retrying transport faults. */
	private List<EmbeddingVector> postWithRetries(String body, int inputCount,
			boolean checkDimension, ReconnectAttempt attempt) throws IOException, InterruptedException {
		int maxAttempts = singleAttempt ? 1 : inputCount == 1 ? MAX_SINGLE_TRANSPORT_ATTEMPTS :
			MAX_BATCH_TRANSPORT_ATTEMPTS;
		return withConnection(attempt, target -> postWithRetries(body, maxAttempts, requestTimeout,
			target, response -> readEmbeddings(response, inputCount, checkDimension)));
	}

	/** Reads a successful embeddings answer. */
	private interface ResponseReader<T> {
		T read(String responseBody) throws IOException;
	}

	/** One restart budget shared by a batch and its splits, or by tokenizing and embedding one input. */
	private static final class ReconnectAttempt {
		private boolean used;
	}

	/** Distinguishes a failure to obtain a replacement from an error in its response. */
	private static final class ReconnectFailure extends IOException {
		ReconnectFailure(IOException cause) {
			super(cause.getMessage(), cause);
		}
	}

	@FunctionalInterface
	private interface ConnectionRequest<T> {
		T send(Connection target) throws IOException, InterruptedException;
	}

	private <T> T withConnection(ConnectionRequest<T> request) throws IOException, InterruptedException {
		return withConnection(new ReconnectAttempt(), request);
	}

	private <T> T withConnection(ReconnectAttempt attempt, ConnectionRequest<T> request)
			throws IOException, InterruptedException {
		Connection target = connection;
		try {
			return request.send(target);
		}
		catch (IOException failure) {
			Reconnect hook = reconnect;
			if (hook == null || attempt.used || !isConnectionFailure(failure)) {
				throw failure;
			}
			attempt.used = true;
			Connection replacement;
			try {
				replacement = reconnect(target, hook);
			}
			catch (IOException e) {
				throw new ReconnectFailure(e);
			}
			return request.send(replacement);
		}
	}

	private synchronized Connection reconnect(Connection failed, Reconnect hook) throws IOException {
		if (connection == failed) {
			Reconnect.Target replacement = hook.reconnect();
			Connection next = Connection.of(replacement.serverAddress(), replacement.auth());
			tokenizeFailed = false;
			tokenizeUnusable = false;
			tokenizeDialect = null;
			connection = next;
		}
		return connection;
	}

	private static boolean isConnectionFailure(IOException failure) {
		if (failure instanceof EmbeddingHttpException) {
			return false;
		}
		for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
			if (cause instanceof ConnectException) {
				return true;
			}
		}
		return isRetriableTransportFailure(failure);
	}

	/**
	 * Posts one request body at most {@code maxAttempts} times, each limited to {@code timeout},
	 * and reads the answer with {@code reader}, retrying transport faults.
	 */
	private <T> T postWithRetries(String body, int maxAttempts, Duration timeout, Connection target,
			ResponseReader<T> reader) throws IOException, InterruptedException {
		return postWithRetries(body, maxAttempts, timeout, timeout, target, reader);
	}

	private <T> T postWithRetries(String body, int maxAttempts, Duration timeout,
			Duration firstTimeoutRetry, Connection target, ResponseReader<T> reader)
			throws IOException, InterruptedException {
		for (int attempt = 1; attempt <= maxAttempts; attempt++) {
			try {
				return reader.read(postEmbeddings(body, timeout, target));
			}
			catch (IOException e) {
				if (attempt == 1 && firstTimeoutRetry.compareTo(timeout) > 0 && isResponseTimeout(e)) {
					Thread.sleep(RETRY_BACKOFF_MILLIS);
					return reader.read(postEmbeddings(body, firstTimeoutRetry, target));
				}
				if (attempt == maxAttempts || !canRetrySameBatch(e)) {
					throw e;
				}
				Thread.sleep(RETRY_BACKOFF_MILLIS * attempt);
			}
		}
		throw new IOException("Embedding request failed unexpectedly");
	}

	/** Posts one request body and returns the body of a successful answer. */
	private String postEmbeddings(String body, Duration timeout, Connection target)
			throws IOException, InterruptedException {
		URI uri = target.embeddingsUri();
		ServerAuth auth = target.auth();
		HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
				.version(HttpClient.Version.HTTP_1_1)
				.timeout(timeout)
				.header("Content-Type", "application/json")
				.header("Accept", "application/json")
				.POST(HttpRequest.BodyPublishers.ofString(body));
		auth.apply(builder);
		HttpRequest request = builder.build();
		auth.checkConnection(uri);
		HttpResponse<String> response =
			client(auth).send(request, HttpResponse.BodyHandlers.ofString());
		requireSuccess(response, uri, auth);
		return response.body();
	}

	private List<EmbeddingVector> readEmbeddings(String response, int inputCount,
			boolean checkDimension) throws IOException {
		List<EmbeddingVector> parsed = parseEmbeddings(response);
		requireCount(parsed.size(), inputCount);
		List<EmbeddingVector> vectors = new ArrayList<>(parsed.size());
		for (EmbeddingVector rawVector : parsed) {
			EmbeddingVector vector = normalize(rawVector);
			if (checkDimension && vector.dimension() != expectedDimension) {
				throw new EmbeddingDimensionException("Embedding dimension " + vector.dimension() +
					" does not match configured dimension " + expectedDimension);
			}
			vectors.add(vector);
		}
		return vectors;
	}

	private static void requireCount(int vectors, int inputs) throws IOException {
		if (vectors != inputs) {
			throw new IOException("Embedding response returned " + vectors + " vectors for " +
				inputs + " inputs");
		}
	}

	private static EmbeddingVector normalize(EmbeddingVector vector) throws IOException {
		try {
			return vector.normalized();
		}
		catch (IllegalArgumentException e) {
			throw new IOException("Embedding response vector is all zeros", e);
		}
	}

	public static String buildEmbeddingRequestBody(String modelId, String text) {
		return buildEmbeddingRequestBody(modelId, List.of(text));
	}

	public static String buildEmbeddingRequestBody(String modelId, List<String> texts) {
		if (texts.isEmpty()) {
			throw new IllegalArgumentException("embedding input batch must not be empty");
		}
		JsonObject requestBody = new JsonObject();
		requestBody.addProperty("model", modelId);
		if (texts.size() == 1) {
			requestBody.addProperty("input", texts.get(0));
		}
		else {
			JsonArray input = new JsonArray();
			for (String text : texts) {
				input.add(text);
			}
			requestBody.add("input", input);
		}
		requestBody.addProperty("truncate_prompt_tokens", TRUNCATE_PROMPT_TOKENS);
		return requestBody.toString();
	}

	/**
	 * A request body with one prompt given as token ids ({@code "input": [id, ...]}). The server
	 * embeds exactly these tokens and adds no special tokens of its own.
	 */
	public static String buildTokenEmbeddingRequestBody(String modelId, List<Integer> tokenIds) {
		if (tokenIds.isEmpty()) {
			throw new IllegalArgumentException("a token prompt must not be empty");
		}
		JsonObject requestBody = new JsonObject();
		requestBody.addProperty("model", modelId);
		JsonArray input = new JsonArray();
		for (int id : tokenIds) {
			input.add(id);
		}
		requestBody.add("input", input);
		requestBody.addProperty("truncate_prompt_tokens", TRUNCATE_PROMPT_TOKENS);
		return requestBody.toString();
	}

	private static List<String> discoverModelIds(HttpClient client, URI modelsUri, ServerAuth auth,
			Duration timeout)
			throws IOException, InterruptedException {
		HttpRequest.Builder builder = HttpRequest.newBuilder(modelsUri)
				.version(HttpClient.Version.HTTP_1_1)
				.timeout(timeout)
				.header("Accept", "application/json")
				.GET();
		auth.apply(builder);
		auth.checkConnection(modelsUri);
		HttpRequest request = builder.build();
		HttpResponse<String> response =
			client.send(request, HttpResponse.BodyHandlers.ofString());
		requireSuccess(response, modelsUri, auth);

		JsonObject root = parseObject(response.body(), modelsUri.toString());
		return parseModelIds(root, modelsUri.toString());
	}

	public static String parseFirstModelId(String body, String label) throws IOException {
		return parseFirstModelId(parseObject(body, label), label);
	}

	private static String parseFirstModelId(JsonObject root, String label) throws IOException {
		return parseModelIds(root, label).get(0);
	}

	/**
	 * The model ids a model list names, in order and without repeats. Entries that are not
	 * objects or have no non-blank string id are skipped, so one odd entry from a gateway does not
	 * hide the usable models; only a list with no usable id fails.
	 */
	private static List<String> parseModelIds(JsonObject root, String label) throws IOException {
		JsonElement data = root.get("data");
		if (data == null || !data.isJsonArray()) {
			throw new IOException("Embedding server model list has no \"data\" array: " + label);
		}
		JsonArray models = data.getAsJsonArray();
		if (models.isEmpty()) {
			throw new NoModelsListedException("Embedding server returned no models: " + label);
		}
		java.util.Set<String> ids = new java.util.LinkedHashSet<>();
		for (JsonElement element : models) {
			if (!element.isJsonObject()) {
				continue;
			}
			JsonElement id = element.getAsJsonObject().get("id");
			if (isString(id) && !id.getAsString().isBlank()) {
				ids.add(id.getAsString());
			}
		}
		if (ids.isEmpty()) {
			throw new IOException("Embedding server model list has no usable model id (" +
				models.size() + (models.size() == 1 ? " entry" : " entries") +
				", none an object with a string \"id\"): " + label);
		}
		return List.copyOf(ids);
	}

	public static EmbeddingVector parseEmbedding(String body) throws IOException {
		return parseEmbeddings(body).get(0);
	}

	public static List<EmbeddingVector> parseEmbeddings(String body) throws IOException {
		List<float[]> raw = parseRawEmbeddings(body);
		List<EmbeddingVector> vectors = new ArrayList<>(raw.size());
		for (float[] values : raw) {
			try {
				vectors.add(new EmbeddingVector(values));
			}
			catch (IllegalArgumentException e) {
				throw new IOException("Embedding response vector is invalid: " + e.getMessage(), e);
			}
		}
		return vectors;
	}

	/**
	 * The vectors of an embeddings answer in input order, with their values as sent: not checked
	 * for finite values, not normalized.
	 */
	private static List<float[]> parseRawEmbeddings(String body) throws IOException {
		JsonObject root = parseObject(body, "embedding response");
		JsonElement dataElement = root.get("data");
		if (dataElement == null || !dataElement.isJsonArray() ||
			dataElement.getAsJsonArray().isEmpty()) {
			throw new IOException("Embedding response has no data array");
		}
		JsonArray data = dataElement.getAsJsonArray();
		List<IndexedValues> vectors = new ArrayList<>(data.size());
		boolean sawIndex = false;
		for (int i = 0; i < data.size(); i++) {
			JsonElement element = data.get(i);
			if (!element.isJsonObject()) {
				throw new IOException("Embedding response data entry " + i + " is not an object");
			}
			JsonObject item = element.getAsJsonObject();
			int index = i;
			JsonElement indexElement = item.get("index");
			if (indexElement != null && indexElement.isJsonPrimitive() &&
				indexElement.getAsJsonPrimitive().isNumber()) {
				index = parseIndex(indexElement.getAsJsonPrimitive());
				sawIndex = true;
			}
			vectors.add(new IndexedValues(index, parseVector(item)));
		}
		if (sawIndex) {
			vectors.sort(Comparator.comparingInt(IndexedValues::index));
			for (int i = 0; i < vectors.size(); i++) {
				if (vectors.get(i).index() != i) {
					throw new IOException("Embedding response indexes must cover 0.." +
						(vectors.size() - 1));
				}
			}
		}
		List<float[]> ordered = new ArrayList<>(vectors.size());
		for (IndexedValues vector : vectors) {
			ordered.add(vector.values());
		}
		return ordered;
	}

	private static int parseIndex(JsonPrimitive index) throws IOException {
		try {
			return index.getAsBigDecimal().intValueExact();
		}
		catch (ArithmeticException | NumberFormatException e) {
			throw new IOException("Embedding response index is not a whole number");
		}
	}

	private static float[] parseVector(JsonObject item) throws IOException {
		JsonElement element = item.get("embedding");
		if (element == null || !element.isJsonArray() || element.getAsJsonArray().isEmpty()) {
			throw new IOException("Embedding response has no embedding vector");
		}
		JsonArray embedding = element.getAsJsonArray();
		float[] values = new float[embedding.size()];
		for (int i = 0; i < embedding.size(); i++) {
			JsonElement value = embedding.get(i);
			if (!value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) {
				throw new IOException(
					"Embedding response vector has a non-numeric value at position " + i);
			}
			try {
				values[i] = value.getAsFloat();
			}
			catch (NumberFormatException e) {
				throw new IOException(
					"Embedding response vector has an invalid number at position " + i);
			}
		}
		return values;
	}

	private static boolean isString(JsonElement element) {
		return element != null && element.isJsonPrimitive() &&
			element.getAsJsonPrimitive().isString();
	}

	private static JsonObject parseObject(String body, String label) throws IOException {
		try {
			JsonElement root = JsonParser.parseString(body);
			if (!root.isJsonObject()) {
				throw new IOException("Expected a JSON object for " + label);
			}
			return root.getAsJsonObject();
		}
		catch (JsonParseException | IllegalStateException e) {
			// Gson failures can contain response values, including an echoed credential.
			throw new IOException("Unable to parse " + label);
		}
	}

	private static void requireSuccess(HttpResponse<String> response, URI uri, ServerAuth auth)
			throws IOException {
		int status = response.statusCode();
		if (status < 200 || status >= 300) {
			String body = auth.redact(response.body());
			String hint = ServerCheckMessages.authHint(status, auth, uri);
			String endpoint = displayEndpoint(uri);
			String message = hint == null
					? "Embedding server returned HTTP " + status + " for " + endpoint + ": " + body
					: "Embedding server returned HTTP " + status + " for " + endpoint + ". " + hint +
						" Server response: " + body;
			throw new EmbeddingHttpException(status, redactDiagnostic(uri, auth, message), body);
		}
	}

	/**
	 * Whether the server rejected a request because an input is longer than its context:
	 * HTTP 400 or 413 whose body says so in the exact words of llama-server b12651 (the
	 * {@code exceed_context_size_error} type, "request (N tokens) exceeds the available context
	 * size", "input (N tokens) is larger than the max context size") or vLLM 0.33.0 ("This model's
	 * maximum context length is", "is longer than the maximum model length of", "exceeds model's
	 * maximum context length"). Other "too long" or "too large" rejections, from a proxy's body
	 * limit or llama-server's physical batch size for example, are not this.
	 */
	static boolean isInputTooLong(IOException e) {
		if (!(e instanceof EmbeddingHttpException http)) {
			return false;
		}
		int status = http.statusCode();
		String body = http.responseBody();
		if ((status != 400 && status != 413) || body == null) {
			return false;
		}
		String lower = body.toLowerCase(Locale.ROOT);
		for (String marker : TOO_LONG_MARKERS) {
			if (lower.contains(marker)) {
				return true;
			}
		}
		return false;
	}

	private static boolean isBatchSizeRejection(IOException e) {
		if (!(e instanceof EmbeddingHttpException http)) {
			return false;
		}
		int status = http.statusCode();
		String body = http.responseBody();
		// Some llama-server versions report the same limit as a server error.
		return status == 413 || (body != null &&
			body.toLowerCase(Locale.ROOT).contains("increase the physical batch size"));
	}

	private static boolean canRetryWithSmallerBatch(IOException e) {
		if (e instanceof HttpTimeoutException) {
			return true;
		}
		if (isRetriableTransportFailure(e)) {
			return true;
		}
		if (e instanceof EmbeddingHttpException httpException) {
			int status = httpException.statusCode();
			return status == 400 || status == 408 || status == 413 || status == 422 ||
				status == 429 || isTransientServerError(status);
		}
		return false;
	}

	private static boolean canRetrySameBatch(IOException e) {
		if (e instanceof HttpTimeoutException || isRetriableTransportFailure(e)) {
			return true;
		}
		if (e instanceof EmbeddingHttpException httpException) {
			int status = httpException.statusCode();
			return status == 408 || status == 429 || isTransientServerError(status);
		}
		return false;
	}

	/** Whether a request timed out waiting for a response after connecting. */
	public static boolean isResponseTimeout(Throwable failure) {
		return failure instanceof HttpTimeoutException && !(failure instanceof HttpConnectTimeoutException);
	}

	/** 5xx except 501 Not Implemented and 505 HTTP Version Not Supported, which never pass. */
	private static boolean isTransientServerError(int status) {
		return status >= 500 && status != 501 && status != 505;
	}

	public static boolean isRetriableTransportFailure(Throwable throwable) {
		Throwable current = throwable;
		while (current != null) {
			if (current instanceof java.io.EOFException) {
				return true;
			}
			String message = current.getMessage();
			if (message != null) {
				String lower = message.toLowerCase(java.util.Locale.ROOT);
				if (lower.contains("header parser received no bytes") ||
					lower.contains("eof reached while reading") ||
					lower.contains("connection reset") ||
					lower.contains("broken pipe") ||
					lower.contains("connection closed") ||
					lower.contains("stream closed")) {
					return true;
				}
			}
			current = current.getCause();
		}
		return false;
	}

	private int batchCountWithinCharBudget(List<String> texts, int offset, int maxCount) {
		int count = 0;
		int chars = 0;
		while (count < maxCount) {
			String text = texts.get(offset + count);
			if (count > 0 && chars + text.length() > maxBatchChars) {
				break;
			}
			chars += text.length();
			count++;
		}
		return Math.max(1, count);
	}

	private static int configuredInt(String property, int defaultValue, int maxValue) {
		String value = System.getProperty(property, "").trim();
		if (value.isBlank()) {
			return defaultValue;
		}
		try {
			int parsed = Integer.parseInt(value);
			if (parsed < 1) {
				return defaultValue;
			}
			return Math.min(parsed, maxValue);
		}
		catch (NumberFormatException e) {
			return defaultValue;
		}
	}

	private static HttpClient createClient() {
		return HttpClient.newBuilder()
				.version(HttpClient.Version.HTTP_1_1)
				.connectTimeout(CONNECT_TIMEOUT)
				.build();
	}

	private static final class EngineHttp {
		private static final HttpClient CLIENT = HttpClient.newBuilder()
			.version(HttpClient.Version.HTTP_1_1).proxy(ProxySelector.of(null))
			.connectTimeout(CONNECT_TIMEOUT).build();
	}

	public static URI normalizeModelsUri(String serverAddress) {
		String address = serverAddress.trim();
		if (!address.contains("://")) {
			address = "http://" + address;
		}
		URI uri = URI.create(address);
		String path = normalizePath(uri.getPath());
		if (path.endsWith("/v1/models")) {
			return withoutQueryOrFragment(uri, path);
		}
		if (path.endsWith("/v1/embeddings")) {
			return withoutQueryOrFragment(uri,
				path.substring(0, path.length() - "/embeddings".length()) + "/models");
		}
		if (path.endsWith("/v1")) {
			return withoutQueryOrFragment(uri, path + "/models");
		}
		return withoutQueryOrFragment(uri, path + "/v1/models");
	}

	/** Whether this provider addresses the same models endpoint as the stored connection. */
	public boolean matchesEndpoint(String address) {
		if (builtinAddress != null) {
			return builtinAddress.format().equals(address);
		}
		try {
			return connection.modelsUri().equals(normalizeModelsUri(address));
		}
		catch (IllegalArgumentException e) {
			return false;
		}
	}

	private static URI embeddingsUriFor(URI modelsUri) {
		String path = normalizePath(modelsUri.getPath());
		if (!path.endsWith("/models")) {
			throw new IllegalArgumentException("models URI must end with /models: " + modelsUri);
		}
		return withoutQueryOrFragment(modelsUri,
			path.substring(0, path.length() - "/models".length()) + "/embeddings");
	}

	/**
	 * The llama.cpp {@code /tokenize} endpoint, at the server root: {@code modelsUri} minus
	 * {@code /v1/models}.
	 */
	private static URI tokenizeUriFor(URI modelsUri) {
		return serverRootUriFor(modelsUri, "/tokenize");
	}

	/** {@code endpoint} at the server root: {@code modelsUri} minus {@code /v1/models}. */
	private static URI serverRootUriFor(URI modelsUri, String endpoint) {
		String path = normalizePath(modelsUri.getPath());
		if (!path.endsWith("/v1/models")) {
			throw new IllegalArgumentException("models URI must end with /v1/models: " + modelsUri);
		}
		return withoutQueryOrFragment(modelsUri,
			path.substring(0, path.length() - "/v1/models".length()) + endpoint);
	}

	private static String normalizePath(String path) {
		String normalized = path == null || path.isBlank() ? "" : path;
		while (normalized.endsWith("/")) {
			normalized = normalized.substring(0, normalized.length() - 1);
		}
		return normalized;
	}

	private static URI withoutQueryOrFragment(URI uri, String path) {
		try {
			String authority = uri.getRawAuthority();
			String rawPath = new URI("http", "placeholder", path, null, null).getRawPath();
			return URI.create(uri.getScheme() + ":" +
				(authority == null ? "" : "//" + authority) + rawPath);
		}
		catch (URISyntaxException e) {
			throw new IllegalArgumentException("Invalid embedding server URI: " + uri, e);
		}
	}

	private record IndexedValues(int index, float[] values) {
	}

	private static final class EmbeddingDimensionException extends IOException {
		EmbeddingDimensionException(String message) {
			super(message);
		}
	}

	/** The model list parsed but named no models. */
	static final class NoModelsListedException extends IOException {
		private NoModelsListedException(String message) {
			super(message);
		}
	}

	static final class EmbeddingHttpException extends IOException {
		private final int statusCode;
		private final String responseBody;

		EmbeddingHttpException(int statusCode, String message, String responseBody) {
			super(message);
			this.statusCode = statusCode;
			this.responseBody = responseBody;
		}

		int statusCode() {
			return statusCode;
		}

		String responseBody() {
			return responseBody;
		}
	}
}
