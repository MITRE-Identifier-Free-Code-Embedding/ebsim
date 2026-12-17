package ghidra.features.bsim.embedding.engine;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;

/** Resolves the two filesystem locations before an isolated engine session uses either one. */
record EngineIsolation(Path settingsFile, Path cacheDir) {
	private static final String SETTINGS_FILE = "ebsim.engine.settingsFile";
	private static final String CACHE_DIR = "ebsim.engine.cacheDir";

	static boolean enabled() {
		return System.getProperty(SETTINGS_FILE) != null || System.getProperty(CACHE_DIR) != null;
	}

	static EngineIsolation resolve() throws IOException {
		String fileValue = System.getProperty(SETTINGS_FILE);
		String cacheValue = System.getProperty(CACHE_DIR);
		if (fileValue == null && cacheValue == null) {
			return null;
		}
		Path file = fileValue == null ? null : validate(parse(fileValue, SETTINGS_FILE), SETTINGS_FILE, false);
		Path cache = cacheValue == null
			? validate(file.resolveSibling(file.getFileName() + ".cache"), CACHE_DIR, true)
			: validate(parse(cacheValue, CACHE_DIR), CACHE_DIR, true);
		if (file == null) {
			file = validate(cache.resolve("settings.properties"), SETTINGS_FILE, false);
		}
		if (cache.startsWith(file)) {
			throw new IOException(CACHE_DIR + " cannot be at or below " + SETTINGS_FILE + ".");
		}
		return new EngineIsolation(file, cache);
	}

	private static Path parse(String value, String property) throws IOException {
		try {
			return Path.of(value);
		}
		catch (InvalidPathException e) {
			throw new IOException(property + " is not a valid path.", e);
		}
	}

	private static Path validate(Path path, String property, boolean directory) throws IOException {
		if (!path.isAbsolute() || (!directory && path.getFileName() == null)) {
			throw new IOException(property + " must be an absolute " +
				(directory ? "directory" : "file") + " path.");
		}
		Path current = path.getRoot();
		for (Path part : path) {
			current = current.resolve(part);
			BasicFileAttributes attributes;
			try {
				attributes = Files.readAttributes(current, BasicFileAttributes.class, NOFOLLOW_LINKS);
			}
			catch (NoSuchFileException e) {
				// The destination and its parent directories may not exist yet.
				continue;
			}
			catch (IOException e) {
				throw new IOException("Could not validate " + property + " (" +
					e.getClass().getSimpleName() + ").", e);
			}
			boolean requireDirectory = directory || !current.equals(path);
			if (requireDirectory ? !attributes.isDirectory() : !attributes.isRegularFile()) {
				throw new IOException(property + " must use a regular path without symbolic links.");
			}
		}
		return path.normalize();
	}
}
