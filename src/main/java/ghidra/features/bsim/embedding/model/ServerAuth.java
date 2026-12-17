package ghidra.features.bsim.embedding.model;

import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.regex.Pattern;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

/**
 * How EBSim authenticates to an embedding server: an optional bearer API key. The key is held in
 * memory only. It is never part of {@link #toString()}, messages, logs or verify commands; those
 * show {@link #envVarName()} instead.
 */
public final class ServerAuth {

	public static final String DEFAULT_ENV_VAR = "EBSIM_API_KEY";
	private static final String ENGINE_KEY_NAME = "the built-in engine key";

	/**
	 * Per-origin auth settings: the environment variable to read (blank means the default) and a
	 * key saved in the user's preferences (may be null).
	 */
	public record AuthSettings(String envVarName, String savedKey) {
		@Override
		public String toString() {
			return "AuthSettings[envVarName=" + envVarName + "]";
		}
	}

	private static final ServerAuth NONE = new ServerAuth(DEFAULT_ENV_VAR, null, false);
	/** Hosts that may receive the default variable over plain http: this computer only. */
	private static final Set<String> LOOPBACK_HOSTS = Set.of("127.0.0.1", "::1", "localhost");
	private static final Function<String, AuthSettings> DEFAULT_LOOKUP =
		origin -> new AuthSettings("", null);
	private static volatile Function<String, AuthSettings> lookup = DEFAULT_LOOKUP;
	/**
	 * Settings for every server, set by a headless run with --api-key-env on its script's thread
	 * only. Consulted before {@link #lookup}, so other threads (the GUI, MCP) keep theirs.
	 */
	private static final ThreadLocal<AuthSettings> THREAD_SETTINGS = new ThreadLocal<>();

	private static final Pattern ENV_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,254}");
	private static final Pattern UPPERCASE_HEX_ESCAPE = Pattern.compile("%[0-9A-F]{2}");
	private static final Gson GSON = new Gson();
	private static final Gson GSON_NO_HTML_ESCAPING =
		new GsonBuilder().disableHtmlEscaping().create();
	/** Longest key accepted; also keeps a saved key under the Preferences value limit. */
	public static final int MAX_KEY_LENGTH = 8000;

	private final String envVarName;
	private final String key;
	private final boolean defaultWithheld;
	private final BooleanSupplier engineLive;
	/**
	 * The key as a server might echo it: raw, URL-encoded, JSON-escaped; longest first. Built on
	 * the first {@link #redact} call, since most auths never redact anything.
	 */
	private volatile List<String> echoForms;

	private ServerAuth(String envVarName, String key, boolean defaultWithheld) {
		this(envVarName, key, defaultWithheld, null);
	}

	private ServerAuth(String envVarName, String key, boolean defaultWithheld, BooleanSupplier engineLive) {
		this.envVarName = envVarName;
		this.key = key;
		this.defaultWithheld = defaultWithheld;
		this.engineLive = engineLive;
	}

	public static ServerAuth none() {
		return NONE;
	}

	/** The launcher's in-memory key, independent of external server credentials. */
	public static ServerAuth engineKey(String key) {
		return engineKey(key, () -> true);
	}

	/** Uses the launcher generation check before sending requests with this key. */
	public static ServerAuth engineKey(String key, BooleanSupplier engineLive) {
		checkKey(key, "The built-in engine");
		return new ServerAuth(ENGINE_KEY_NAME, key, false, java.util.Objects.requireNonNull(engineLive));
	}

	boolean isEngineKey() {
		return engineLive != null;
	}

	static final class EngineUnavailableException extends ConnectException {
		EngineUnavailableException() {
			super("The built-in engine connection is no longer available.");
		}
	}

	void checkConnection(URI target) throws EngineUnavailableException {
		if (engineLive != null && (!"127.0.0.1".equals(target.getHost()) || !engineLive.getAsBoolean())) {
			throw new EngineUnavailableException();
		}
	}

	/**
	 * Resolves the key for a server. The environment variable wins over the saved key; values are
	 * trimmed; an unset or blank variable and no saved key means no key.
	 * <p>
	 * The default variable {@link #DEFAULT_ENV_VAR} is read only for https servers and for
	 * loopback hosts (127.0.0.1, ::1, localhost), so a key meant for a trusted server never goes
	 * in clear text to another host. A plain-http server on another host gets a key only from a
	 * variable named for it in {@code settings} (or by headless {@code --api-key-env}) or from
	 * its saved key.
	 */
	public static ServerAuth resolve(URI serverUri, Function<String, String> env,
			AuthSettings settings) {
		String name = envVarNameFor(settings);
		boolean readEnv = readsEnvironment(serverUri, settings);
		String value = readEnv ? clean(env.apply(name)) : null;
		if (value != null) {
			checkKey(value, "The environment variable " + name);
		}
		else if (settings != null) {
			value = clean(settings.savedKey());
			if (value != null) {
				checkKey(value, "The saved API key for this server");
			}
		}
		return new ServerAuth(name, value, !readEnv && value == null);
	}

	/**
	 * Whether {@link #resolve} takes the key for this server from the environment rather than
	 * from {@code settings.savedKey()}: the variable it reads holds a non-blank value. Never
	 * throws for an unusable value; resolve reports that.
	 */
	public static boolean keyFromEnvironment(URI serverUri, Function<String, String> env,
			AuthSettings settings) {
		return readsEnvironment(serverUri, settings) &&
			clean(env.apply(envVarNameFor(settings))) != null;
	}

	/** The variable resolve reads for these settings: the named one, else the default. */
	public static String envVarNameFor(AuthSettings settings) {
		return settings == null || settings.envVarName() == null ||
			settings.envVarName().isBlank() ? DEFAULT_ENV_VAR : settings.envVarName().trim();
	}

	/** A named variable is always read; the default only where it may be sent. */
	private static boolean readsEnvironment(URI serverUri, AuthSettings settings) {
		boolean named = settings != null && settings.envVarName() != null &&
			!settings.envVarName().isBlank();
		return named || mayReceiveDefault(serverUri);
	}

	/** Whether the default variable may be sent to this server: https or a loopback host. */
	static boolean mayReceiveDefault(URI serverUri) {
		String scheme = serverUri.getScheme();
		if (scheme != null && scheme.equalsIgnoreCase("https")) {
			return true;
		}
		String host = serverUri.getHost();
		if (host == null) {
			return false;
		}
		host = host.toLowerCase(Locale.ROOT);
		if (host.startsWith("[") && host.endsWith("]")) {
			host = host.substring(1, host.length() - 1);
		}
		return LOOPBACK_HOSTS.contains(host);
	}

	/**
	 * True when a trimmed key can be sent in an HTTP header: 1 to {@link #MAX_KEY_LENGTH}
	 * printable ASCII characters, no spaces or control characters.
	 */
	public static boolean isUsableKey(String key) {
		if (key == null || key.isEmpty() || key.length() > MAX_KEY_LENGTH) {
			return false;
		}
		for (int i = 0; i < key.length(); i++) {
			char c = key.charAt(i);
			if (c < 0x21 || c > 0x7E) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Rejects an unusable key with a message naming where it came from, never the key itself.
	 *
	 * @param source for example "The environment variable EBSIM_API_KEY" or "The typed key"
	 */
	public static void checkKey(String key, String source) {
		if (!isUsableKey(key)) {
			String hint = key != null && key.regionMatches(true, 0, "Bearer ", 0, 7)
					? " Paste only the token, without the \"Bearer \" prefix."
					: "";
			throw new IllegalArgumentException(source + " does not hold a usable API key: " +
				"use at most " + MAX_KEY_LENGTH + " printable ASCII characters, with no " +
				"spaces, quotes from a word processor or line breaks." + hint);
		}
	}

	/**
	 * Installs the process-wide settings lookup by origin; null restores the default. A headless
	 * run's --api-key-env still wins on that run's own thread (see {@link #callWithApiKeyEnv}).
	 */
	public static void setLookup(Function<String, AuthSettings> settingsByOrigin) {
		lookup = settingsByOrigin == null ? DEFAULT_LOOKUP : settingsByOrigin;
	}

	/**
	 * Runs {@code body} with every server resolved on this thread reading its key from the named
	 * variable (headless --api-key-env), then restores what this thread had, even when the body
	 * fails. Other threads are unaffected: a headless run inside the GUI's JVM never changes the
	 * keys the GUI or MCP resolve meanwhile. Providers must be created on this thread; a provider
	 * keeps the auth it was created with. A null name runs the body unchanged.
	 *
	 * @throws IllegalArgumentException if the name is not an environment variable name; the body
	 *             does not run then
	 */
	public static <T> T callWithApiKeyEnv(String envVarName, Callable<T> body) throws Exception {
		if (envVarName == null) {
			return body.call();
		}
		if (!isValidEnvVarName(envVarName.trim())) {
			throw new IllegalArgumentException(
				"--api-key-env must be an environment variable name (letters, digits, underscore)");
		}
		AuthSettings previous = THREAD_SETTINGS.get();
		THREAD_SETTINGS.set(new AuthSettings(envVarName.trim(), null));
		try {
			return body.call();
		}
		finally {
			if (previous == null) {
				THREAD_SETTINGS.remove();
			}
			else {
				THREAD_SETTINGS.set(previous);
			}
		}
	}

	/** True for a usable environment variable name (letters, digits, underscore). */
	public static boolean isValidEnvVarName(String name) {
		return name != null && ENV_NAME.matcher(name).matches();
	}

	/**
	 * Resolves auth for a server address from this thread's headless --api-key-env, if any, else
	 * the process-wide lookup, and the environment.
	 */
	public static ServerAuth forServer(URI serverUri) {
		AuthSettings override = THREAD_SETTINGS.get();
		AuthSettings settings = override != null ? override : lookup.apply(origin(serverUri));
		return resolve(serverUri, System::getenv, settings);
	}

	/** {@code scheme://host:port}, with the default port made explicit and the path ignored. */
	public static String origin(URI uri) {
		String scheme = uri.getScheme() == null ? "http" : uri.getScheme().toLowerCase(Locale.ROOT);
		int port = uri.getPort();
		if (port < 0) {
			port = "https".equals(scheme) ? 443 : 80;
		}
		String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
		return scheme + "://" + host + ":" + port;
	}

	public boolean present() {
		return key != null;
	}

	/**
	 * True when no key was sent because the server uses plain http on another host and only the
	 * default variable was available for it: the default is never sent there (see
	 * {@link #resolve}). Messages use this to say how to send a key to such a server.
	 */
	public boolean defaultVariableWithheld() {
		return defaultWithheld;
	}

	/**
	 * Tells keys apart without revealing them, for caches keyed per key: {@code "none"} without a
	 * key, else the first 16 hex characters of the key's SHA-256.
	 */
	public String keyIdentity() {
		if (key == null) {
			return "none";
		}
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256")
					.digest(key.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(digest, 0, 8);
		}
		catch (NoSuchAlgorithmException e) {
			// Every Java platform provides SHA-256.
			throw new IllegalStateException("SHA-256 is not available", e);
		}
	}

	/** The variable name for messages; never the key. */
	public String envVarName() {
		return envVarName;
	}

	public void apply(HttpRequest.Builder builder) {
		if (key != null) {
			try {
				builder.header("Authorization", "Bearer " + key);
			}
			catch (IllegalArgumentException e) {
				// The JDK's message quotes the whole header value; never pass it on.
				throw new IllegalArgumentException("The API key from " + envVarName +
					" or the saved key cannot be sent in an HTTP header.");
			}
		}
	}

	/**
	 * Replaces every occurrence of the key in the text with ***, including its URL-encoded and
	 * JSON-escaped forms; a no-op without a key.
	 */
	public String redact(String text) {
		if (key == null || text == null) {
			return text;
		}
		List<String> forms = echoForms;
		if (forms == null) {
			// Racing threads compute the same list; either result may be kept.
			forms = echoForms(key);
			echoForms = forms;
		}
		for (String form : forms) {
			text = text.replace(form, "***");
		}
		return text;
	}

	@Override
	public String toString() {
		return "ServerAuth[envVarName=" + envVarName + ", present=" + present() + "]";
	}

	private static List<String> echoForms(String key) {
		List<String> forms = new ArrayList<>();
		forms.add(key);
		String url = URLEncoder.encode(key, StandardCharsets.UTF_8);
		addForm(forms, url);
		addForm(forms, lowercaseHex(url));
		addForm(forms, url.replace("+", "%20"));
		addForm(forms, unquote(GSON.toJson(key)));
		addForm(forms, unquote(GSON_NO_HTML_ESCAPING.toJson(key)));
		forms.sort((a, b) -> Integer.compare(b.length(), a.length()));
		return List.copyOf(forms);
	}

	private static void addForm(List<String> forms, String form) {
		if (!form.isEmpty() && !forms.contains(form)) {
			forms.add(form);
		}
	}

	private static String lowercaseHex(String url) {
		return UPPERCASE_HEX_ESCAPE.matcher(url)
				.replaceAll(m -> m.group().toLowerCase(Locale.ROOT));
	}

	private static String unquote(String json) {
		return json.substring(1, json.length() - 1);
	}

	private static String clean(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.strip();
		return trimmed.isEmpty() ? null : trimmed;
	}
}
