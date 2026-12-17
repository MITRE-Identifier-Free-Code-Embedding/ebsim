package ghidra.features.bsim.embedding.model;

import java.net.ConnectException;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.nio.channels.UnresolvedAddressException;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Builds the user-facing text for a failed embedding server check.
 */
final class ServerCheckMessages {

	private static final int MAX_BODY_CHARS = 300;
	private static final int MAX_LISTED_MODELS = 20;

	// An HTML page may open with an XML prolog and comments before its doctype or <html> tag.
	private static final Pattern HTML_HINT = Pattern.compile(
		"(?is)^(?:\\s|<\\?xml.*?\\?>|<!--.*?-->)*(<!doctype\\s+html|<html[\\s>])");
	private static final Pattern HTML_COMMENT = Pattern.compile("(?s)<!--.*?-->");
	private static final Pattern HTML_ENTITY =
		Pattern.compile("&(?:#(\\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|([a-zA-Z]+));");
	private static final Map<String, String> NAMED_ENTITIES = Map.of("amp", "&", "lt", "<",
		"gt", ">", "quot", "\"", "apos", "'", "nbsp", " ");
	private static final Pattern HTML_TITLE = Pattern.compile("(?is)<title[^>]*>(.*?)</title>");
	private static final Pattern HTML_NON_TEXT =
		Pattern.compile("(?is)<(head|script|style)\\b.*?</\\1\\s*>");

	private ServerCheckMessages() {
	}

	static ServerCheckException classify(ServerCheckException.Stage stage, Throwable cause,
			URI modelsUri, URI embeddingsUri, String modelId, ServerAuth auth) {
		String hostPort = hostPort(modelsUri);
		URI checked = stage == ServerCheckException.Stage.MODELS ? modelsUri : embeddingsUri;
		String explanation = ModelServerEmbeddingProvider.redactDiagnostic(checked, auth,
			explain(stage, cause, hostPort, modelsUri, embeddingsUri, auth));
		if (auth.isEngineKey()) {
			return new ServerCheckException(stage, explanation, List.of(), cause);
		}
		// The embeddings command repeats the probe request discover() sends. Before a model is
		// known (the model list check failed) it carries a placeholder the user must replace.
		String model = modelId == null || modelId.isBlank()
				? ServerCheckException.MODEL_ID_PLACEHOLDER
				: modelId;
		String body = ModelServerEmbeddingProvider.buildEmbeddingRequestBody(model,
			ModelServerEmbeddingProvider.preparedProbe());
		String authHeader = auth.present()
				? " -H \"Authorization: Bearer $" + shellSafeVarName(auth.envVarName()) + "\""
				: "";
		List<String> commands = List.of("curl " +
			shellQuote(ModelServerEmbeddingProvider.displayEndpoint(modelsUri)) + authHeader,
			"curl " + shellQuote(ModelServerEmbeddingProvider.displayEndpoint(embeddingsUri)) + authHeader +
				" -H 'Content-Type: application/json' -d " + shellQuote(body));
		return new ServerCheckException(stage, explanation, commands.stream()
				.map(command -> ModelServerEmbeddingProvider.redactDiagnostic(checked, auth, command))
				.toList(), cause);
	}

	/**
	 * A model-selection failure: the requested model is not listed, or several are listed and
	 * none was requested.
	 */
	static ServerCheckException modelSelection(String requestedModel, List<String> offered,
			URI modelsUri, URI embeddingsUri, ServerAuth auth) {
		int shown = Math.min(offered.size(), MAX_LISTED_MODELS);
		String list = String.join(", ", offered.subList(0, shown));
		if (offered.size() > shown) {
			list += ", and " + (offered.size() - shown) + " more";
		}
		String explanation;
		if (requestedModel == null || requestedModel.isBlank()) {
			explanation = "The server at " + hostPort(modelsUri) + " lists several models. " +
				"Choose one: " + list + ".";
		}
		else {
			explanation = "The server at " + hostPort(modelsUri) + " does not list the model '" +
				requestedModel + "'. It offers: " + list + ".";
		}
		ServerCheckException base = classify(ServerCheckException.Stage.MODELS, null, modelsUri,
			embeddingsUri, offered.isEmpty() ? null : offered.get(0), auth);
		return new ServerCheckException(ServerCheckException.Stage.MODELS,
			ModelServerEmbeddingProvider.redactDiagnostic(modelsUri, auth, explanation),
			base.verifyCommands(), offered, null);
	}

	private static String hostPort(URI uri) {
		String authority = ModelServerEmbeddingProvider.endpointAuthority(uri);
		return authority.isEmpty() ? "an unknown address" : authority;
	}

	/** A variable name safe to place unquoted-after-$ inside double quotes in a shell command. */
	private static String shellSafeVarName(String name) {
		return name.matches("[A-Za-z_][A-Za-z0-9_]*") ? name : ServerAuth.DEFAULT_ENV_VAR;
	}

	private static String shellQuote(String value) {
		return "'" + value.replace("'", "'\\''") + "'";
	}

	private static String explain(ServerCheckException.Stage stage, Throwable cause,
			String hostPort, URI modelsUri, URI embeddingsUri, ServerAuth auth) {
		URI checked = stage == ServerCheckException.Stage.MODELS ? modelsUri : embeddingsUri;
		// HttpClient reports an unresolvable host as ConnectException caused by
		// UnresolvedAddressException, so look for resolve failures in the whole chain first.
		for (Throwable t = cause; t != null; t = t.getCause()) {
			if (t instanceof UnresolvedAddressException || t instanceof UnknownHostException) {
				return "The host name in " + hostPort +
					" could not be resolved. Check the server address.";
			}
		}
		for (Throwable t = cause; t != null; t = t.getCause()) {
			if (t instanceof ConnectException) {
				return "Could not connect to the embedding server at " + hostPort +
					". Check that it is running and the address is right.";
			}
			if (t instanceof HttpTimeoutException) {
				long seconds = t instanceof HttpConnectTimeoutException
						? ModelServerEmbeddingProvider.CONNECT_TIMEOUT.toSeconds()
						: ModelServerEmbeddingProvider.CHECK_TIMEOUT.toSeconds();
				return "The embedding server at " + hostPort + " did not answer within " +
					seconds + " seconds.";
			}
			if (t instanceof ModelServerEmbeddingProvider.EmbeddingHttpException http) {
				return explainHttp(stage, http.statusCode(), http.responseBody(), checked,
					auth);
			}
			if (t instanceof ModelServerEmbeddingProvider.NoModelsListedException) {
				return "The server at " + hostPort + " lists no models at " +
					ModelServerEmbeddingProvider.displayEndpoint(modelsUri) +
					". Start it with a model loaded.";
			}
		}
		String message = cause == null ? null : cause.getMessage();
		String name = stage == ServerCheckException.Stage.MODELS ? "Model list check"
				: "Embedding check";
		if (message == null) {
			message = cause == null ? "unknown error" : cause.getClass().getSimpleName();
		}
		return name + " failed: " + message;
	}

	/**
	 * The explanation for HTTP 401 or 403 from a server, or null for any other status. It says
	 * whether a key was missing or rejected and names the variable EBSim read, never the key.
	 * Server checks and every later request (search, ingest, naming, headless, MCP) share it.
	 */
	static String authHint(int status, ServerAuth auth, URI uri) {
		String server = "The server at " + hostPort(uri);
		if (auth.isEngineKey() && (status == 401 || status == 403)) {
			return server + " rejected the built-in engine key (HTTP " + status + ").";
		}
		String name = auth.envVarName();
		String setKey = "the environment variable " + name + " to your key, or save a key for" +
			" this server in Configure Database; headless runs use --api-key-env.";
		String checkKey = " Check the value of " + name + " or the key saved for this server in" +
			" Configure Database.";
		if (auth.defaultVariableWithheld()) {
			setKey = "an API key variable other than " + ServerAuth.DEFAULT_ENV_VAR + " for this" +
				" server, or save a key for it, in Configure Database; headless runs name the" +
				" variable with --api-key-env. EBSim sends " + ServerAuth.DEFAULT_ENV_VAR +
				" only to https servers and to 127.0.0.1, ::1 or localhost, never over plain" +
				" http to another host.";
		}
		if (status == 401) {
			return auth.present()
					? server + " rejected the API key that was sent (HTTP 401)." + checkKey
					: server + " requires an API key (HTTP 401). Set " + setKey;
		}
		if (status == 403) {
			return auth.present()
					? server + " rejected the API key (HTTP 403)." + checkKey
					: server + " refused the request (HTTP 403). It may require an API key: set " +
						setKey;
		}
		return null;
	}

	/** Built-in HTTP guidance that is safe to report without a response body. */
	static String httpGuidance(ServerCheckException.Stage stage, int status, URI checked,
			ServerAuth auth) {
		String hint = authHint(status, auth, checked);
		if (hint != null || stage != ServerCheckException.Stage.EMBEDDINGS) {
			return hint;
		}
		return switch (status) {
			case 404 -> "The server has no embeddings endpoint. Start vLLM with " +
				"--runner pooling --convert embed (older vLLM: --task embed). " +
				"On Apple Silicon see the README section \"Apple Silicon\".";
			case 501 -> "The server does not implement POST /v1/embeddings, so it is not an " +
				"OpenAI-compatible embeddings endpoint.";
			default -> null;
		};
	}

	private static String explainHttp(ServerCheckException.Stage stage, int status, String body,
			URI checked, ServerAuth auth) {
		String hint = httpGuidance(stage, status, checked, auth);
		if (stage == ServerCheckException.Stage.EMBEDDINGS && status == 404) {
			return ModelServerEmbeddingProvider.displayEndpoint(checked) +
				" returned HTTP 404. " + hint;
		}
		if (status == 401 || status == 403) {
			return hint;
		}
		String shown = body == null ? "" : cleanBody(body);
		if (shown.length() > MAX_BODY_CHARS) {
			shown = shown.substring(0, MAX_BODY_CHARS) + "...";
		}
		String prefix = ModelServerEmbeddingProvider.displayEndpoint(checked) +
			" returned HTTP " + status;
		if (hint != null) {
			prefix += ". " + hint;
		}
		return prefix + ": " + shown;
	}

	/**
	 * Strips tags and comments from an HTML error page and decodes its character references;
	 * other bodies are only stripped of a byte order mark and surrounding whitespace.
	 */
	static String cleanBody(String body) {
		if (body.startsWith("\uFEFF")) {
			body = body.substring(1);
		}
		if (!HTML_HINT.matcher(body).find()) {
			return body.strip();
		}
		body = HTML_COMMENT.matcher(body).replaceAll(" ");
		Matcher titleMatcher = HTML_TITLE.matcher(body);
		String title = titleMatcher.find() ? toText(titleMatcher.group(1)) : "";
		String text = toText(HTML_NON_TEXT.matcher(body).replaceAll(" "));
		if (title.isEmpty()) {
			return text;
		}
		if (text.startsWith(title)) {
			text = text.substring(title.length()).strip();
		}
		return text.isEmpty() ? title : title + ": " + text;
	}

	private static String toText(String html) {
		// Tags go first, so a decoded &lt; is kept as text.
		return collapse(decodeEntities(stripTags(html)));
	}

	/** Decodes the common named references and numeric ones in a single pass. */
	private static String decodeEntities(String text) {
		Matcher m = HTML_ENTITY.matcher(text);
		StringBuilder out = new StringBuilder();
		while (m.find()) {
			String replacement = m.group();
			if (m.group(3) != null) {
				replacement = NAMED_ENTITIES.getOrDefault(m.group(3), replacement);
			}
			else {
				int codePoint = m.group(1) != null ? Integer.parseInt(m.group(1))
						: Integer.parseInt(m.group(2), 16);
				if (Character.isValidCodePoint(codePoint) && codePoint != 0) {
					replacement = new String(Character.toChars(codePoint));
				}
			}
			m.appendReplacement(out, Matcher.quoteReplacement(replacement));
		}
		m.appendTail(out);
		return out.toString();
	}

	private static String stripTags(String html) {
		return html.replaceAll("(?s)<[^>]*>", " ");
	}

	private static String collapse(String text) {
		return text.replaceAll("\\s+", " ").strip();
	}
}
