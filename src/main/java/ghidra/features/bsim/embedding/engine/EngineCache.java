package ghidra.features.bsim.embedding.engine;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Map;
import java.util.Objects;

/** Version-independent cache locations for built-in engine files. */
public record EngineCache(Path root) {
	public EngineCache {
		Objects.requireNonNull(root, "cache root");
	}

	public static Path defaultRoot(String osName, Map<String, String> env, Path home) {
		Path base = switch (Platform.normalizeOs(osName)) {
			case "macos" -> home.resolve("Library/Caches");
			case "windows" -> cacheBase(env.get("LOCALAPPDATA"), home.resolve("AppData/Local"));
			default -> cacheBase(env.get("XDG_CACHE_HOME"), home.resolve(".cache"));
		};
		return base.resolve("ebsim");
	}

	private static Path cacheBase(String value, Path fallback) {
		if (value != null) {
			try {
				Path path = fallback.getFileSystem().getPath(value);
				if (path.isAbsolute()) {
					return path;
				}
			}
			catch (InvalidPathException ignored) {
				// An unusable environment path falls back to the home directory.
			}
		}
		return fallback;
	}

	public Path engineDir(String tag, EngineBuild build) {
		return root.resolve("engine").resolve(tag).resolve(build.id());
	}

	public Path modelFile(String modelId, String fileName) {
		return root.resolve("models").resolve(modelId).resolve(fileName);
	}

	public Path downloads() {
		return root.resolve("downloads");
	}

	public Path runDir(String configKey) {
		return root.resolve("run").resolve(configKey);
	}
}
