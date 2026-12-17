package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.engine.launcher.AliveLock;

class CacheCleanerTest {
	public static final class CleanerMain {
		public static void main(String[] args) throws IOException {
			var cache = new EngineCache(Path.of(args[0]));
			long freed = CacheCleaner.deleteUnused(cache, CURRENT, CacheCleaner.unused(cache, CURRENT));
			long expected = Long.parseLong(args[1]);
			if (expected < 0 ? freed <= 0 : freed != expected) {
				throw new AssertionError("Cleaner freed " + freed + " bytes");
			}
		}
	}
	private static final String OLD_CONFIG = "b1234-linux-x64-cpu-F16-c32768-f1";
	private static final EngineManifest CURRENT = new EngineManifest(2, "model", "b12345",
		"q8.gguf", List.of(model("q8.gguf", "Q8_0"), model("f16.gguf", "F16")));

	@TempDir Path root;

	@BeforeEach
	void useCanonicalTemporaryDirectory() throws IOException {
		root = root.toRealPath();
	}

	@Test
	void keepsTheCurrentTagAndListedModels() throws Exception {
		file("engine/b12345/linux-x64-cpu/llama-server");
		file("models/model/q8.gguf");
		file("models/model/f16.gguf");
		assertEquals(List.of(), CacheCleaner.unused(cache(), CURRENT, Set.of()));
	}

	@Test
	void removesOtherTagsAndUnlistedModels() throws Exception {
		Path binary = file("engine/b1234/linux-x64-cpu/llama-server");
		Path lock = file("engine/b1234/linux-x64-cpu.acquire.lock");
		Path oldModel = file("models/model/old.gguf");
		Path otherModel = file("models/old-model/q8.gguf");
		Path notes = file("models/old-model/notes.txt");
		List<Path> unused = CacheCleaner.unused(cache(), CURRENT, Set.of());
		assertEquals(List.of(root.resolve("engine/b1234"), oldModel, otherModel), unused);
		assertEquals(9, CacheCleaner.deleteUnused(cache(), CURRENT, unused));
		assertFalse(Files.exists(binary));
		assertFalse(Files.exists(oldModel));
		assertFalse(Files.exists(otherModel));
		assertTrue(Files.exists(lock));
		assertTrue(Files.isRegularFile(root.resolve("engine/b1234.acquire.lock")));
		assertTrue(Files.isRegularFile(oldModel.resolveSibling("old.gguf.acquire.lock")));
		assertTrue(Files.exists(notes));
		assertEquals(List.of(), CacheCleaner.unused(cache(), CURRENT, Set.of()));
	}

	@Test
	void deleteUnusedSkipsFoldersOfRunningEngines() throws Exception {
		Path old = file("engine/b1234/linux-x64-cpu/llama-server");
		List<Path> confirmed = CacheCleaner.unused(cache(), CURRENT, Set.of());
		assertTrue(CacheCleaner.unused(cache(), CURRENT, Set.of(OLD_CONFIG)).isEmpty());
		Path run = Files.createDirectories(cache().runDir(OLD_CONFIG));
		try (var ignored = AliveLock.hold(run)) {
			assertEquals(0, CacheCleaner.deleteUnused(cache(), CURRENT, confirmed));
			assertTrue(Files.exists(old));
		}
		assertFalse(AliveLock.launcherAlive(run));
		assertEquals(3, CacheCleaner.deleteUnused(cache(), CURRENT, confirmed));
	}

	@Test
	void neverTouchesRunFolders() throws Exception {
		Path log = file("run/" + OLD_CONFIG + "/launcher.log");
		Path scratch = file("downloads/old.gguf");
		assertEquals(List.of(), CacheCleaner.unused(cache(), CURRENT, Set.of()));
		assertEquals(0, CacheCleaner.deleteUnused(cache(), CURRENT, List.of(log, scratch)));
		assertTrue(Files.exists(log));
		assertTrue(Files.exists(scratch));
	}

	@Test
	void unreadableRunEntryProtectsItsTagAndKeepsScanning() throws Exception {
		Path protectedBinary = file("engine/b1234/linux-x64-cpu/llama-server");
		Path otherBinary = file("engine/b1111/linux-x64-cpu/llama-server");
		Path run = Files.createDirectories(cache().runDir(OLD_CONFIG));
		Files.createDirectory(run.resolve("start.lock"));
		assertEquals(List.of(otherBinary.getParent().getParent()), CacheCleaner.unused(cache(), CURRENT));
		assertTrue(Files.exists(protectedBinary));
	}

	@Test
	void neverFollowsSymlinksOrDeletesOutsideTheCache() throws Exception {
		Path outside = file("outside/old.gguf").getParent();
		Path cachePath = Files.createDirectory(root.resolve("cache"));
		var cache = new EngineCache(cachePath);
		Path binary = file("cache/engine/b1234/cpu/llama-server");
		var tagLink = link(cachePath.resolve("engine/b1111"), outside);
		var modelLink = link(cachePath.resolve("models/other"), outside);
		var nestedLink = link(binary.getParent().resolve("outside-link"), outside);
		var fileLink = link(cachePath.resolve("models/model/old.gguf"), outside.resolve("old.gguf"));
		var confirmed = List.of(binary.getParent().getParent(), outside.resolve("old.gguf"),
			tagLink, modelLink.resolve("old.gguf"), nestedLink, fileLink);
		assertEquals(3, CacheCleaner.deleteUnused(cache, CURRENT, confirmed));
		assertFalse(Files.exists(binary));
		for (Path link : List.of(tagLink, modelLink, nestedLink, fileLink)) {
			assertTrue(Files.isSymbolicLink(link));
		}
		assertEquals("123", Files.readString(outside.resolve("old.gguf")));
		assertEquals(0, CacheCleaner.sizeBytes(cache));
	}

	@Test
	void refusesCachePathThroughSymlink() throws Exception {
		Path binary = file("real/cache/engine/b1234/cpu/llama-server");
		Path alias = link(root.resolve("alias"), root.resolve("real"));
		var cache = new EngineCache(alias.resolve("cache"));
		Path tag = cache.root().resolve("engine/b1234");
		var failure = assertThrows(CacheCleaner.LinkedCachePathException.class,
			() -> CacheCleaner.unused(cache, CURRENT));
		assertTrue(failure.getMessage().contains("symbolic link"));
		assertThrows(IOException.class, () -> CacheCleaner.deleteUnused(cache, CURRENT, List.of(tag)));
		assertThrows(IOException.class, () -> CacheCleaner.sizeBytes(cache));
		assertTrue(Files.exists(binary));
		assertFalse(Files.exists(binary.getParent().getParent().resolveSibling("b1234.acquire.lock")));
	}

	private static Path link(Path path, Path target) throws IOException {
		Files.createDirectories(path.getParent());
		try {
			return Files.createSymbolicLink(path, target);
		}
		catch (IOException | UnsupportedOperationException e) {
			assumeTrue(false, "Symbolic links unavailable: " + e.getClass().getSimpleName());
			throw e;
		}
	}

	@Test
	void skipsBuildAndSnapshotsDuringAcquisition() throws Exception {
		Path binary = file("engine/b1234/linux-x64-cpu/llama-server");
		Path snapshot = file("engine/b1234/.archives-linux-x64-cpu.42/server.zip");
		Path extraction = file("engine/b1234/linux-x64-cpu.9e59f6ff-16df-4d1a-9df9-0b6fb795aa5c.tmp/new");
		Path legacyScratch = file("engine/b1234/.archives-43/server.zip");
		List<Path> candidates = CacheCleaner.unused(cache(), CURRENT);
		EngineFiles.locked(binary.getParent().getParent(), () -> false, () -> {
			assertEquals(0, CacheCleaner.deleteUnused(cache(), CURRENT, candidates));
			assertTrue(Files.exists(binary));
			assertTrue(Files.exists(snapshot));
			assertTrue(Files.exists(extraction));
			return binary.getParent();
		});
		assertEquals(9, CacheCleaner.deleteUnused(cache(), CURRENT, candidates));
		assertTrue(Files.exists(legacyScratch));
		assertTrue(CacheCleaner.unused(cache(), CURRENT).isEmpty());
	}

	@Test
	void sizeCountsEveryFile() throws Exception {
		assertEquals(0, CacheCleaner.sizeBytes(cache()));
		file("engine/b1234/cpu/llama-server");
		file("downloads/partial");
		file("run/config/engine.log");
		file("models/model/f16.gguf");
		assertEquals(12, CacheCleaner.sizeBytes(cache()));
	}

	private EngineCache cache() {
		return new EngineCache(root);
	}

	private Path file(String relative) throws Exception {
		Path file = root.resolve(relative);
		Files.createDirectories(file.getParent());
		return Files.writeString(file, "123");
	}

	private static ManifestFile model(String name, String quant) {
		return new ManifestFile(name, ManifestFile.Kind.MODEL, "gguf", quant,
			3, "a".repeat(64), null, null, null, List.of());
	}
}
