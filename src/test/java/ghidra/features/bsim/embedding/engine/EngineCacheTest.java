package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.prefs.Preferences;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

import ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator;
import ghidra.features.bsim.embedding.ui.MemoryPreferences;

class EngineCacheTest {
	@TempDir
	Path home;

	@Test
	void defaultRootPerOs() {
		Path override = home.resolve("override");
		assertEquals(home.resolve("Library/Caches/ebsim"),
			EngineCache.defaultRoot("Mac OS X", Map.of("XDG_CACHE_HOME", override.toString()), home));
		assertEquals(override.resolve("ebsim"),
			EngineCache.defaultRoot("Linux", Map.of("XDG_CACHE_HOME", override.toString()), home));
		assertEquals(home.resolve(".cache/ebsim"), EngineCache.defaultRoot("Linux", Map.of(), home));
		for (String ignored : List.of("", "relative", "invalid\0path")) {
			assertEquals(home.resolve(".cache/ebsim"),
				EngineCache.defaultRoot("Linux", Map.of("XDG_CACHE_HOME", ignored), home));
		}
	}

	@Test
	@EnabledOnOs(value = OS.WINDOWS, disabledReason = "Requires Windows drive and path semantics")
	void defaultWindowsRootUsesAnAbsoluteLocalAppDataPath() {
		Path windowsHome = Path.of("C:\\Users\\Example");
		String localAppData = "D:\\Redirected\\Local";
		assertEquals(Path.of(localAppData, "ebsim"), EngineCache.defaultRoot("Windows 11",
			Map.of("LOCALAPPDATA", localAppData), windowsHome));
		Path fallback = windowsHome.resolve("AppData\\Local\\ebsim");
		assertEquals(fallback, EngineCache.defaultRoot("Windows 11", Map.of(), windowsHome));
		for (String ignored : List.of("", "relative", "D:drive-relative", "invalid\0path")) {
			assertEquals(fallback,
				EngineCache.defaultRoot("Windows 11", Map.of("LOCALAPPDATA", ignored), windowsHome));
		}
	}

	@Test
	@ResourceLock(Resources.SYSTEM_PROPERTIES)
	void cacheFolderSettingMovesEveryPath() throws Throwable {
		Path root = home.resolve("a cache folder");
		Preferences node = new MemoryPreferences();
		node.put("cacheFolder", root.toString());
		EngineSettingsTest.withOverrides(null, null, () -> {
			EngineCache cache = new EngineCache(EngineSettings.load(node).cacheFolder());
			EngineBuild build = new EngineBuild("macos", "arm64", "cpu", Accelerator.METAL);
			assertEquals(root.resolve("engine/b12651/macos-arm64-cpu"), cache.engineDir("b12651", build));
			assertEquals(root.resolve("models/model-id/model.gguf"),
				cache.modelFile("model-id", "model.gguf"));
			assertEquals(root.resolve("downloads"), cache.downloads());
			assertEquals(root.resolve("run/config-key"), cache.runDir("config-key"));
		});
	}
}
