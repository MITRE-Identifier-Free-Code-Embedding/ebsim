package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.prefs.Preferences;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

import ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator;
import ghidra.features.bsim.embedding.ui.MemoryPreferences;

@ResourceLock(Resources.SYSTEM_PROPERTIES)
class EngineSettingsTest {
	private static final String SETTINGS_FILE = "ebsim.engine.settingsFile";
	private static final String CACHE_DIR = "ebsim.engine.cacheDir";

	@TempDir
	Path tmp;

	@Test
	void systemCacheDirectoryOverridesTheStoredCache() throws Throwable {
		Path root = tmp.toRealPath().resolve("isolated-cache");
		withOverrides(null, root.toString(), () -> {
			EngineSettings settings = new EngineSettings("https://mirror.example", null,
				tmp.resolve("stored-cache"), null, false, 15, 8192);
			assertEquals(root, settings.cacheFolder());
			assertEquals(tmp.resolve("stored-cache"), settings.cacheFolderOverride());
		});
	}

	@Test
	void savingTheLocalFolderPreservesTheOtherEngineSettings() throws Throwable {
		Path work = tmp.toRealPath();
		withOverrides(work.resolve("settings.properties").toString(), null, () -> {
			var before = new EngineSettings("https://mirror.example/%2F", tmp.resolve("previous"),
				tmp.resolve("cache"), "F16", true, 60, 8192);
			before.save();
			Path selected = work.resolve("prepared engine files");
			EngineSettings.saveLocalFolder(selected);
			assertEquals(new EngineSettings(before.baseUrl(), selected, before.cacheFolderOverride(),
				before.modelQuant(), before.forceCpu(), before.idleMinutes(), before.contextTokens()),
				EngineSettings.load());
		});
	}

	@Test
	void eitherOverrideIsolatesBothStores() throws Throwable {
		assertEquals(NoDiskPreferencesFactory.class.getName(),
			System.getProperty("java.util.prefs.PreferencesFactory"));
		assertThrows(AssertionError.class, Preferences::userRoot);
		Path work = tmp.toRealPath();
		Path file = work.resolve("isolated.properties");
		Path cache = work.resolve("isolated-cache");
		checkIsolatedRoundTrip(file, null, file, work.resolve("isolated.properties.cache"));
		checkIsolatedRoundTrip(null, cache, cache.resolve("settings.properties"), cache);
		checkIsolatedRoundTrip(work.resolve("both.properties"), cache,
			work.resolve("both.properties"), cache);
	}

	private void checkIsolatedRoundTrip(Path file, Path cache, Path expectedFile, Path expectedCache)
			throws Throwable {
		withOverrides(file == null ? null : file.toString(), cache == null ? null : cache.toString(),
			() -> {
				EngineSettings defaults = EngineSettings.load();
				assertEquals(expectedCache, defaults.cacheFolder());
				assertFalse(Files.exists(expectedFile));
				EngineSettings settings = new EngineSettings("https://mirror.example/%2F",
					tmp.resolve("répertoire"), tmp.resolve("stored-cache"), "F16", true, 60, 8192);
				settings.save();
				assertEquals(settings, EngineSettings.load());
				assertEquals(expectedCache, EngineSettings.load().cacheFolder());
				Properties saved = new Properties();
				try (Reader reader = Files.newBufferedReader(expectedFile)) {
					saved.load(reader);
				}
				assertEquals(Map.of("baseUrl", settings.baseUrl(), "localFolder",
					settings.localFolder().toString(), "cacheFolder", settings.cacheFolderOverride().toString(),
					"modelQuant", "F16", "forceCpu", "true", "idleMinutes", "60", "contextTokens",
					"8192"), saved);
				if (Files.getFileAttributeView(expectedFile, PosixFileAttributeView.class) != null) {
					assertEquals(PosixFilePermissions.fromString("rw-------"),
						Files.getPosixFilePermissions(expectedFile));
				}
				Files.writeString(expectedFile, "modelQuant=invalid\nidleMinutes=60\n");
				assertNull(EngineSettings.load().modelQuant());
				assertEquals(60, EngineSettings.load().idleMinutes());
				defaults.save();
				assertEquals(defaults, EngineSettings.load());
				assertFalse(Files.readString(expectedFile).contains("cacheFolder="));
			});
	}

	@Test
	void invalidIsolationReportsThePropertyThroughCheckedErrors() throws Throwable {
		withOverrides(null, "relative", () -> {
			var settings = new EngineSettings("https://mirror.example", null, null, null, false,
				15, 8192);
			for (Executable operation : List.<Executable>of(EngineSettings::load, settings::cacheFolder,
					settings::save, BuiltinEngineResolver::resolveDefault)) {
				var error = assertThrows(IOException.class, operation);
				assertTrue(error.getMessage().contains(CACHE_DIR), error::getMessage);
				assertTrue(error.getMessage().contains("absolute"), error::getMessage);
			}
		});
		withOverrides("invalid\u0000path", null, () -> {
			var error = assertThrows(IOException.class, EngineSettings::load);
			assertTrue(error.getMessage().contains(SETTINGS_FILE), error::getMessage);
		});
	}

	@Test
	void invalidOverridePathsFailWithoutFallingBack() throws Throwable {
		withOverrides("relative", null, () ->
			assertThrows(IOException.class, EngineSettings::load));
		withOverrides(null, "relative", () ->
			assertThrows(IOException.class, EngineSettings::load));
		Path work = tmp.toRealPath();
		Path target = Files.createDirectory(work.resolve("target"));
		Path link = work.resolve("link");
		try {
			Files.createSymbolicLink(link, target);
		}
		catch (UnsupportedOperationException | FileSystemException e) {
			assumeTrue(false, "Symbolic links unavailable: " + e);
		}
		withOverrides(null, link.toString(), () ->
			assertThrows(IOException.class, EngineSettings::load));
		withOverrides(link.resolve("settings.properties").toString(), null, () ->
			assertThrows(IOException.class, EngineSettings::load));
		Path file = Files.writeString(work.resolve("settings.properties"), "forceCpu=true\n");
		Path linkedFile = Files.createSymbolicLink(work.resolve("linked.properties"), file);
		withOverrides(linkedFile.toString(), null, () ->
			assertThrows(IOException.class, EngineSettings::load));
	}

	static void withOverrides(String settings, String cache, Executable action) throws Throwable {
		String oldSettings = System.getProperty(SETTINGS_FILE);
		String oldCache = System.getProperty(CACHE_DIR);
		try {
			setProperty(SETTINGS_FILE, settings);
			setProperty(CACHE_DIR, cache);
			action.execute();
		}
		finally {
			setProperty(SETTINGS_FILE, oldSettings);
			setProperty(CACHE_DIR, oldCache);
		}
	}

	private static void setProperty(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	@Test
	void settingsRoundTripThroughPreferences() {
		MemoryPreferences node = new MemoryPreferences();
		EngineSettings settings = new EngineSettings("https://mirror.example/v2",
			tmp.resolve("local models"), tmp.resolve("alternate cache"), "F16", true, 60, 8192);
		settings.save(node);
		assertEquals(settings, EngineSettings.load(node));
		assertEquals(1, node.flushCount());

		new EngineSettings(settings.baseUrl(), null, settings.cacheFolderOverride(), settings.modelQuant(),
			settings.forceCpu(), settings.idleMinutes(), settings.contextTokens()).save(node);
		assertNull(node.get("localFolder", null));
		assertNull(EngineSettings.load(node).localFolder());
	}

	@Test
	void missingSettingsUseDefaults() throws Throwable {
		MemoryPreferences node = new MemoryPreferences();
		EngineSettings settings = EngineSettings.load(node);
		EngineSettings explicit = new EngineSettings(settings.baseUrl(), null, tmp, null, false,
			settings.idleMinutes(), settings.contextTokens());
		explicit.save(node);
		assertEquals(tmp.toString(), node.get("cacheFolder", null));
		settings.save(node);
		assertNull(node.get("cacheFolder", null));
		assertEquals("https://huggingface.co/the-mitre-corporation/" +
			"BUSTA-IFCE-Qwen3-0.6B-GGUF/resolve/main", settings.baseUrl());
		assertNull(settings.localFolder());
		withOverrides(null, null, () ->
			assertEquals(EngineCache.defaultRoot(System.getProperty("os.name"), System.getenv(),
				Path.of(System.getProperty("user.home"))), settings.cacheFolder()));
		assertNull(settings.modelQuant());
		assertFalse(settings.forceCpu());
		assertEquals(15, settings.idleMinutes());
		assertEquals(32768, settings.contextTokens());
	}

	@Test
	void idleMinutesOutsideOneTo1440IsRefused() {
		Preferences node = new MemoryPreferences();
		for (int valid : new int[] { 1, 1440 }) {
			node.putInt("idleMinutes", valid);
			assertEquals(valid, EngineSettings.load(node).idleMinutes());
		}
		for (String invalid : List.of("0", "1441", "2147483648")) {
			node.put("idleMinutes", invalid);
			assertEquals(15, EngineSettings.load(node).idleMinutes());
		}
		for (int invalid : new int[] { 0, 1441 }) {
			assertThrows(IllegalArgumentException.class, () -> new EngineSettings(
				"https://mirror.example/v2", null, tmp, null, false, invalid, 8192));
		}
	}

	@Test
	void baseUrlKeepsPercentEncodingAndLosesTrailingSlash() {
		Preferences node = new MemoryPreferences();
		String encoded = "https://mirror.example/api/v4/projects/ifce%2Febsim/packages/v2";
		node.put("baseUrl", encoded + "/");
		EngineSettings settings = EngineSettings.load(node);
		assertEquals(encoded, settings.baseUrl());
		settings.save(node);
		assertEquals(encoded, node.get("baseUrl", null));
	}

	@Test
	void contextOutsideChoicesIsRefused() {
		Preferences node = new MemoryPreferences();
		node.putInt("contextTokens", 16384);
		assertEquals(32768, EngineSettings.load(node).contextTokens());
		assertThrows(IllegalArgumentException.class, () -> new EngineSettings(
			"https://mirror.example/v2", null, tmp, null, false, 15, 16384));
	}

	@Test
	void invalidStoredValuesUsePerKeyDefaultsAndWarnOnce() {
		Preferences node = new MemoryPreferences();
		Map<String, String> invalid = Map.of(
			"baseUrl", "file:///private-mirror",
			"localFolder", "private-local",
			"cacheFolder", "private-cache",
			"modelQuant", "private-future-quant",
			"forceCpu", "private-boolean",
			"idleMinutes", "private-minutes",
			"contextTokens", "16384");
		List<String> warnings = new ArrayList<>();
		Set<String> warnedKeys = new HashSet<>();
		node.put("localFolder", " ");
		node.put("cacheFolder", "");
		assertEquals(EngineSettings.load(new MemoryPreferences()),
			EngineSettings.load(node, warnedKeys, warnings::add));
		assertTrue(warnings.isEmpty(), warnings::toString);
		node.remove("localFolder");
		node.remove("cacheFolder");
		for (var entry : invalid.entrySet()) {
			String key = entry.getKey();
			node.put(key, entry.getValue());
			Preferences empty = new MemoryPreferences();
			if (!key.equals("idleMinutes")) {
				node.putInt("idleMinutes", 60);
				empty.putInt("idleMinutes", 60);
			}
			assertEquals(EngineSettings.load(empty), EngineSettings.load(node, warnedKeys, warnings::add), key);
			assertEquals(EngineSettings.load(empty), EngineSettings.load(node, warnedKeys, warnings::add), key);
			assertEquals(1, warnings.size(), key);
			assertTrue(warnings.getFirst().contains(key), warnings::toString);
			assertFalse(warnings.getFirst().contains(entry.getValue()), warnings::toString);
			assertEquals(entry.getValue(), node.get(key, null));
			warnings.clear();
			node.remove(key);
			node.remove("idleMinutes");
		}
	}

	@Test
	void explicitSettingsRefuseRelativeFoldersWithClearMessages() {
		Path relative = Path.of("relative");
		assertTrue(assertThrows(IllegalArgumentException.class, () -> new EngineSettings(
			"https://mirror.example", relative, tmp, null, false, 15, 8192))
				.getMessage().contains("Local folder must be an absolute path"));
		assertTrue(assertThrows(IllegalArgumentException.class, () -> new EngineSettings(
			"https://mirror.example", tmp, relative, null, false, 15, 8192))
				.getMessage().contains("Cache folder must be an absolute path"));
	}

	@Test
	void explicitSettingsRequireHttpUrlAndNonblankQuant() {
		for (String invalid : new String[] { null, " ", "ftp://mirror.example", "https:/mirror",
			"https://mirror.example/%zz", "https://user:token@mirror.example",
			"https://mirror.example/path?key=value", "https://mirror.example/path#anchor" }) {
			assertTrue(assertThrows(IllegalArgumentException.class, () -> new EngineSettings(
				invalid, null, tmp, null, false, 15, 8192)).getMessage().contains("HTTP or HTTPS"));
		}
		assertThrows(IllegalArgumentException.class, () -> new EngineSettings(
			"http://mirror.example:8080", null, tmp, " ", false, 15, 8192));
		assertEquals("http://mirror.example:8080", new EngineSettings(
			"http://mirror.example:8080/", null, tmp, null, false, 15, 8192).baseUrl());
	}

	@Test
	void explainsWhyTheHttpClientCannotUseAnUnderscoreHost() {
		var error = assertThrows(IllegalArgumentException.class, () -> new EngineSettings(
			"https://mirror_host.example/v2", null, tmp, null, false, 15, 8192));
		assertTrue(error.getMessage().contains("underscore"), error::getMessage);
	}

	@Test
	void launchDefaultsMatchLeadDecision() {
		assertEquals("BUSTA-IFCE-Qwen3-0.6B", EngineDefaults.MODEL_ALIAS);
		assertEquals(Duration.ofSeconds(90), EngineDefaults.START_TIMEOUT);
		assertEquals(Duration.ofSeconds(5), EngineDefaults.POLL_INTERVAL);
		assertEquals(1, EngineDefaults.FLAGS_VERSION);
		assertEquals(List.of(8192, 32768), EngineDefaults.CONTEXT_CHOICES);
		assertEquals(2048, EngineDefaults.BATCH);
		assertEquals(2048, EngineDefaults.UBATCH);
		assertEquals("on", EngineDefaults.FLASH_ATTN);
	}

	@Test
	void modelDefaultUsesAcceleratorEvenWhenTheArchiveIsShared() {
		EngineBuild cpu = new EngineBuild("macos", "arm64", "cpu", Accelerator.CPU);
		EngineBuild metal = new EngineBuild("macos", "arm64", "cpu", Accelerator.METAL);
		EngineBuild cuda = new EngineBuild("linux", "x64", "cuda-12.8", Accelerator.CUDA);
		assertEquals(cpu.id(), metal.id());
		Preferences node = new MemoryPreferences();
		EngineSettings automatic = EngineSettings.load(node);
		assertEquals("F16", automatic.resolvedModelQuant(cpu));
		assertEquals("Q8_0", automatic.resolvedModelQuant(metal));
		assertEquals("Q8_0", automatic.resolvedModelQuant(cuda));

		for (String quant : List.of("F16", "Q8_0")) {
			new EngineSettings(automatic.baseUrl(), null, tmp, quant, false, 15, 32768).save(node);
			assertEquals(quant, node.get("modelQuant", null));
			for (EngineBuild build : List.of(cpu, metal, cuda)) {
				assertEquals(quant, EngineSettings.load(node).resolvedModelQuant(build));
			}
		}
		automatic.save(node);
		assertNull(node.get("modelQuant", null));
		assertEquals("F16", EngineSettings.load(node).resolvedModelQuant(cpu));
	}
}
