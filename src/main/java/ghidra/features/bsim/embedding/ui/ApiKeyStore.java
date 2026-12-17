package ghidra.features.bsim.embedding.ui;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.prefs.Preferences;

import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.model.ServerAuth.AuthSettings;

/**
 * Per-server API key settings for the GUI, keyed by server origin (scheme, host, port; the path is
 * ignored). The environment variable name and a key the user chose to save live in a Preferences
 * node; a key the user typed without saving is held in memory for this Ghidra session only.
 * Preference key names are a hash of the origin, never the key.
 */
public final class ApiKeyStore {

	private static final String ENV_SUFFIX = ".env";
	private static final String KEY_SUFFIX = ".key";
	private static final String TYPED_KEY = "The typed key";

	private final Preferences node;
	private final Map<String, String> sessionKeys = new HashMap<>();
	private final Map<String, Object> generations = new HashMap<>();

	public ApiKeyStore(Preferences node) {
		this.node = node;
	}

	/** The settings for a server: its variable name (blank means the default) and its key. */
	public synchronized AuthSettings settingsFor(URI server) {
		return settingsForOrigin(ServerAuth.origin(server));
	}

	/** {@link #settingsFor(URI)} by origin, as {@link ServerAuth#setLookup} supplies it. */
	public synchronized AuthSettings settingsForOrigin(String origin) {
		String id = id(origin);
		String sessionKey = sessionKeys.get(origin);
		String key = sessionKey != null ? sessionKey : node.get(id + KEY_SUFFIX, null);
		return new AuthSettings(node.get(id + ENV_SUFFIX, ""), key);
	}

	/**
	 * Saves the variable name and key for a server's origin. A blank key removes the saved key;
	 * a blank name or the default name removes the stored name. Any session-only key for the
	 * origin is dropped.
	 *
	 * @throws IllegalArgumentException if the name is not a valid environment variable name or
	 *             the key cannot be sent in an HTTP header; nothing is written then
	 */
	public synchronized void save(URI server, String envVarName, String keyOrBlank) {
		String name = envVarName == null ? "" : envVarName.trim();
		if (!name.isEmpty() && !ServerAuth.isValidEnvVarName(name)) {
			throw new IllegalArgumentException(
				"The API key variable must be an environment variable name " +
					"(letters, digits, underscore)");
		}
		String key = checked(keyOrBlank);
		String origin = ServerAuth.origin(server);
		String id = id(origin);
		generations.put(origin, new Object());
		sessionKeys.remove(origin);
		if (name.isEmpty() || name.equals(ServerAuth.DEFAULT_ENV_VAR)) {
			// Only a custom name is stored, so a server on the default leaves no entry behind.
			node.remove(id + ENV_SUFFIX);
		}
		else {
			node.put(id + ENV_SUFFIX, name);
		}
		if (key == null) {
			node.remove(id + KEY_SUFFIX);
		}
		else {
			node.put(id + KEY_SUFFIX, key);
		}
	}

	/** Forgets everything for a server's origin: saved name, saved key and session key. */
	public synchronized void clear(URI server) {
		String origin = ServerAuth.origin(server);
		String id = id(origin);
		generations.put(origin, new Object());
		sessionKeys.remove(origin);
		node.remove(id + ENV_SUFFIX);
		node.remove(id + KEY_SUFFIX);
	}

	/** True when a key for this server is saved in the preferences (not just for the session). */
	public synchronized boolean hasSavedKey(URI server) {
		return node.get(id(ServerAuth.origin(server)) + KEY_SUFFIX, null) != null;
	}

	/** The variable name to show for a server: the saved one, else the default. */
	public synchronized String envVarNameFor(URI server) {
		String name = settingsFor(server).envVarName();
		return name == null || name.isBlank() ? ServerAuth.DEFAULT_ENV_VAR : name;
	}

	/** Uses a key for this server until Ghidra exits, without saving it. */
	public synchronized void useForSession(URI server, String key) {
		String cleaned = checked(key);
		String origin = ServerAuth.origin(server);
		generations.put(origin, new Object());
		if (cleaned == null) {
			sessionKeys.remove(origin);
		}
		else {
			sessionKeys.put(origin, cleaned);
		}
	}

	/**
	 * The settings the Configure Database dialog would apply, without applying them: a typed key
	 * wins, a blank one keeps the current key. The default variable name counts as no name, as
	 * {@link #save} stores it, so a check treats the prefilled default the way later requests
	 * will (see {@link ServerAuth#resolve}).
	 */
	public synchronized AuthSettings pending(URI server, String envVarName, String typedKey) {
		String key = checked(typedKey);
		if (key == null) {
			key = settingsFor(server).savedKey();
		}
		String name = envVarName == null ? "" : envVarName.trim();
		return new AuthSettings(name.equals(ServerAuth.DEFAULT_ENV_VAR) ? "" : name, key);
	}

	/**
	 * Applies the Configure Database dialog's API key fields. The key in effect is the typed one,
	 * or the current one when the field is blank. With {@code saveKey} it is saved in the
	 * preferences; without, any saved key is removed and the key is kept for this session only.
	 */
	public synchronized void apply(URI server, String envVarName, String typedKey, boolean saveKey) {
		String key = pending(server, envVarName, typedKey).savedKey();
		if (saveKey) {
			save(server, envVarName, key);
		}
		else {
			save(server, envVarName, "");
			useForSession(server, key);
		}
	}

	/**
	 * Captures the effective settings and an in-memory origin action token under the same lock
	 * used by all reads and mutations. Even an explicit same-value write invalidates the token.
	 */
	public synchronized CheckedSettings capture(URI server, String envVarName, String typedKey) {
		String origin = ServerAuth.origin(server);
		AuthSettings settings = pending(server, envVarName, typedKey);
		Object generation = generations.computeIfAbsent(origin, ignored -> new Object());
		return new CheckedSettings(this, origin, generation, settings);
	}

	@FunctionalInterface
	public interface ConfigurationWrite {
		void save() throws IOException;
	}

	/** An immutable checked value bound to this store and one normalized server origin. */
	public static final class CheckedSettings {
		private final ApiKeyStore store;
		private final String origin;
		private final Object generation;
		private final AuthSettings settings;

		private CheckedSettings(ApiKeyStore store, String origin, Object generation,
				AuthSettings settings) {
			this.store = store;
			this.origin = origin;
			this.generation = generation;
			this.settings = settings;
		}

		public AuthSettings settingsFor(URI server) {
			requireOrigin(server);
			return settings;
		}

		public boolean isCurrent() {
			return store.isCurrent(this);
		}

		public boolean applyTo(URI server, boolean saveKey) {
			try {
				return applyTo(server, saveKey, () -> {});
			}
			catch (IOException impossible) {
				throw new AssertionError(impossible);
			}
		}

		/** Completes the accepted database write before publishing the checked credentials. */
		public boolean applyTo(URI server, boolean saveKey, ConfigurationWrite configuration)
				throws IOException {
			requireOrigin(server);
			return store.applyChecked(this, server, saveKey, configuration);
		}

		private void requireOrigin(URI server) {
			if (!origin.equals(ServerAuth.origin(server))) {
				throw new IllegalArgumentException("Checked API key settings belong to another server.");
			}
		}
	}

	private synchronized boolean isCurrent(CheckedSettings checked) {
		return generations.get(checked.origin) == checked.generation;
	}

	private synchronized boolean applyChecked(CheckedSettings checked, URI server, boolean saveKey,
			ConfigurationWrite configuration) throws IOException {
		if (!isCurrent(checked)) {
			return false;
		}
		configuration.save();
		// Do not resolve a blank field again. The complete checked value is the value to apply.
		AuthSettings settings = checked.settings;
		if (saveKey) {
			save(server, settings.envVarName(), settings.savedKey());
		}
		else {
			save(server, settings.envVarName(), "");
			useForSession(server, settings.savedKey());
		}
		return true;
	}

	/** Makes every provider in this process resolve its key through this store. */
	public void installAsLookup() {
		ServerAuth.setLookup(this::settingsForOrigin);
	}

	private static String id(String origin) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256")
					.digest(origin.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(digest);
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 is unavailable", e);
		}
	}

	/** The trimmed key, null when blank; rejects a key that cannot be sent, without echo. */
	private static String checked(String value) {
		String key = clean(value);
		if (key != null) {
			ServerAuth.checkKey(key, TYPED_KEY);
		}
		return key;
	}

	private static String clean(String value) {
		if (value == null) {
			return null;
		}
		String trimmed = value.strip();
		return trimmed.isEmpty() ? null : trimmed;
	}
}
