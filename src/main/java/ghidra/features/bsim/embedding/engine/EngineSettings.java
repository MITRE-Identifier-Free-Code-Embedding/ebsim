package ghidra.features.bsim.embedding.engine;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.StringWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.prefs.BackingStoreException;
import java.util.prefs.Preferences;

import ghidra.features.bsim.embedding.engine.launcher.OwnerOnlyFiles;

/**
 * User settings shared by built-in engine clients across Ghidra versions.
 * A null model quant selects the default for the accelerator used at launch.
 */
public record EngineSettings(String baseUrl, Path localFolder, Path cacheFolderOverride, String modelQuant,
		boolean forceCpu, int idleMinutes, int contextTokens) {
	private static final Set<String> WARNED_KEYS = ConcurrentHashMap.newKeySet();

	public EngineSettings {
		baseUrl = normalizeBaseUrl(baseUrl);
		absoluteFolder(localFolder, "Local folder");
		absoluteFolder(cacheFolderOverride, "Cache folder");
		validateModelQuant(modelQuant);
		validateIdleMinutes(idleMinutes);
		validateContextTokens(contextTokens);
	}

	/** Enables temporary storage for the plugin's other GUI preferences during an isolated run. */
	public static boolean isIsolated() {
		return EngineIsolation.enabled();
	}

	private static Preferences node() {
		return Preferences.userRoot().node("/ghidra/features/bsim/embedding/engine");
	}

	public static EngineSettings load() throws IOException {
		return load(EngineIsolation.resolve());
	}

	static EngineSettings load(EngineIsolation isolation) throws IOException {
		if (isolation == null) {
			return load(node());
		}
		Properties properties = new Properties();
		try (var reader = new InputStreamReader(
				Files.newInputStream(isolation.settingsFile(), NOFOLLOW_LINKS), StandardCharsets.UTF_8)) {
			properties.load(reader);
		}
		catch (NoSuchFileException e) {
			// An isolated session starts with defaults until its first save.
		}
		catch (IOException e) {
			throw new IOException("Could not read built-in engine settings.", e);
		}
		return load(properties::getProperty, WARNED_KEYS, EngineSettings::warn);
	}

	static EngineSettings load(Preferences node) {
		return load(node, WARNED_KEYS, EngineSettings::warn);
	}

	private static void warn(String message) {
		EngineLog.warn(EngineSettings.class, message, null);
	}

	static EngineSettings load(Preferences node, Set<String> warnedKeys, Consumer<String> warning) {
		return load(key -> node.get(key, null), warnedKeys, warning);
	}

	private static EngineSettings load(Function<String, String> read, Set<String> warnedKeys,
			Consumer<String> warning) {
		Consumer<String> warnOnce = key -> {
			if (warnedKeys.add(key)) {
				warning.accept("Invalid engine preference '" + key + "'. Using its default.");
			}
		};
		return new EngineSettings(
			load(read, warnOnce, "baseUrl", EngineDefaults.DEFAULT_BASE_URL, EngineSettings::normalizeBaseUrl),
			load(read, warnOnce, "localFolder", null, value -> storedFolder(value, "Local folder")),
			load(read, warnOnce, "cacheFolder", null, value -> storedFolder(value, "Cache folder")),
			load(read, warnOnce, "modelQuant", null, EngineSettings::validateModelQuant),
			load(read, warnOnce, "forceCpu", false, EngineSettings::parseBoolean),
			load(read, warnOnce, "idleMinutes", EngineDefaults.IDLE_MINUTES,
				value -> validateIdleMinutes(Integer.parseInt(value))),
			load(read, warnOnce, "contextTokens", EngineDefaults.CONTEXT_TOKENS,
				value -> validateContextTokens(Integer.parseInt(value))));
	}

	public Path cacheFolder() throws IOException {
		return cacheFolder(EngineIsolation.resolve());
	}

	Path cacheFolder(EngineIsolation isolation) {
		if (isolation != null) {
			return isolation.cacheDir();
		}
		return cacheFolderOverride == null
				? EngineCache.defaultRoot(System.getProperty("os.name"), System.getenv(),
					Path.of(System.getProperty("user.home")))
				: cacheFolderOverride;
	}

	public String resolvedModelQuant(EngineBuild build) {
		return modelQuant == null ? EngineDefaults.defaultModelQuant(build) : modelQuant;
	}

	public void save() throws IOException {
		EngineIsolation isolation = EngineIsolation.resolve();
		if (isolation == null) {
			save(node());
			return;
		}
		Path file = isolation.settingsFile();
		try {
			var content = new StringWriter();
			properties().store(content, null);
			Files.createDirectories(file.getParent());
			OwnerOnlyFiles.writeAtomically(file, content.toString());
		}
		catch (IOException e) {
			throw new IOException("Could not persist built-in engine settings.", e);
		}
	}

	public static void saveLocalFolder(Path localFolder) throws IOException {
		var current = load();
		if (!Objects.equals(localFolder, current.localFolder())) {
			new EngineSettings(current.baseUrl(), localFolder, current.cacheFolderOverride(),
				current.modelQuant(), current.forceCpu(), current.idleMinutes(), current.contextTokens())
					.save();
		}
	}

	private Properties properties() {
		var properties = new Properties();
		properties.setProperty("baseUrl", baseUrl);
		if (localFolder != null) {
			properties.setProperty("localFolder", localFolder.toString());
		}
		if (cacheFolderOverride != null) {
			properties.setProperty("cacheFolder", cacheFolderOverride.toString());
		}
		if (modelQuant != null) {
			properties.setProperty("modelQuant", modelQuant);
		}
		properties.setProperty("forceCpu", Boolean.toString(forceCpu));
		properties.setProperty("idleMinutes", Integer.toString(idleMinutes));
		properties.setProperty("contextTokens", Integer.toString(contextTokens));
		return properties;
	}

	void save(Preferences node) {
		Properties properties = properties();
		for (String key : List.of("localFolder", "cacheFolder", "modelQuant")) {
			if (!properties.containsKey(key)) {
				node.remove(key);
			}
		}
		for (String key : properties.stringPropertyNames()) {
			node.put(key, properties.getProperty(key));
		}
		try {
			node.flush();
		}
		catch (BackingStoreException e) {
			throw new IllegalStateException("Could not persist built-in engine settings.", e);
		}
	}

	private static <T> T load(Function<String, String> read, Consumer<String> warn, String key, T defaultValue,
			Function<String, T> parse) {
		String value = read.apply(key);
		if (value == null) {
			return defaultValue;
		}
		try {
			return parse.apply(value);
		}
		catch (IllegalArgumentException e) {
			warn.accept(key);
			return defaultValue;
		}
	}

	private static String normalizeBaseUrl(String value) {
		String message = "The engine base URL must be an absolute HTTP or HTTPS URL without credentials, query or fragment.";
		if (value == null) {
			throw new IllegalArgumentException(message);
		}
		String url = value.strip();
		URI uri;
		try {
			uri = URI.create(url);
		}
		catch (IllegalArgumentException e) {
			throw new IllegalArgumentException(message);
		}
		// The downloader appends a file name to this directory URL.
		String authority = uri.getRawAuthority();
		if (uri.getHost() == null && authority != null && authority.contains("_") &&
				!authority.contains("@")) {
			throw new IllegalArgumentException(message + " Java HTTP clients require a host name " +
				"without underscores.");
		}
		if (uri.getHost() == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null ||
			uri.getRawFragment() != null || !("http".equalsIgnoreCase(uri.getScheme()) ||
			"https".equalsIgnoreCase(uri.getScheme()))) {
			throw new IllegalArgumentException(message);
		}
		int end = url.length();
		while (url.charAt(end - 1) == '/') {
			end--;
		}
		return url.substring(0, end);
	}

	private static Path storedFolder(String value, String label) {
		return value.isBlank() ? null : absoluteFolder(Path.of(value), label);
	}

	private static Path absoluteFolder(Path path, String label) {
		if (path != null && !path.isAbsolute()) {
			throw new IllegalArgumentException(label + " must be an absolute path.");
		}
		return path;
	}

	private static String validateModelQuant(String quant) {
		if (quant != null && !EngineDefaults.DEFAULT_MODEL_QUANT.equals(quant) &&
			!EngineDefaults.CPU_MODEL_QUANT.equals(quant)) {
			throw new IllegalArgumentException("Engine model quant must be " +
				EngineDefaults.DEFAULT_MODEL_QUANT + " or " + EngineDefaults.CPU_MODEL_QUANT + ".");
		}
		return quant;
	}

	private static int validateIdleMinutes(int value) {
		if (value < 1 || value > 1440) {
			throw new IllegalArgumentException("Engine idle minutes must be between 1 and 1440.");
		}
		return value;
	}

	private static int validateContextTokens(int value) {
		if (!EngineDefaults.CONTEXT_CHOICES.contains(value)) {
			throw new IllegalArgumentException("Engine context tokens must be one of " +
				EngineDefaults.CONTEXT_CHOICES + ".");
		}
		return value;
	}

	private static boolean parseBoolean(String value) {
		if (!"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value)) {
			throw new IllegalArgumentException("Engine forceCpu must be true or false.");
		}
		return Boolean.parseBoolean(value);
	}
}
