package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.ProjectDefaultDatabaseSpec;
import ghidra.features.bsim.embedding.engine.EngineStop;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;

class EngineStopDatabasesTest {
	@TempDir
	Path root;

	@Test
	void listsKnownMatchingFoldersForEitherAccelerator() throws Exception {
		Path active = database("active/same", "ebsim-builtin:Q8_0/c32768");
		Path recent = database("recent/same", "ebsim-builtin:Q8_0/c32768");
		Path project = database("project", "ebsim-builtin:Q8_0/c32768");
		Path remote = database("remote", "http://127.0.0.1:8080");
		Path differentQuant = database("quant", "ebsim-builtin:F16/c32768");
		Path differentContext = database("context", "ebsim-builtin:Q8_0/c8192");
		Path spec = root.resolve("project.properties");
		ProjectDefaultDatabaseSpec.fromConfig(spec, new EmbeddingDatabaseConfig(project,
			"ebsim-builtin:Q8_0/c32768", 2)).save();
		for (String device : List.of("cpu", "metal")) {
			var matches = EngineStopDatabases.find(target(device), List.of(active, recent, active,
				remote, differentQuant, differentContext), spec);
			assertEquals(List.of(active.toRealPath(), recent.toRealPath(), project.toRealPath()),
				matches.directories());
			assertFalse(matches.incomplete());
		}
	}

	@Test
	void skipsUnreadableAndMalformedMetadataAndDisclosesIncompleteDiscovery() throws Exception {
		Path invalid = database("invalid", "ebsim-builtin:Q8_0/c7");
		Path missing = root.resolve("missing");
		Path valid = database("valid", "ebsim-builtin:Q8_0/c32768");
		var matches = EngineStopDatabases.find(target("cpu"), List.of(invalid, missing, valid), null);
		assertEquals(List.of(valid.toRealPath()), matches.directories());
		assertTrue(matches.incomplete());
	}

	@Test
	void usesSavedProjectAddressWhenTheStoreIsUnavailable() throws Exception {
		Path missing = root.resolve("missing-project-store");
		Path spec = root.resolve("project.properties");
		ProjectDefaultDatabaseSpec.fromConfig(spec, new EmbeddingDatabaseConfig(missing,
			"ebsim-builtin:Q8_0/c32768", 2)).save();
		var matches = EngineStopDatabases.find(target("cpu"), List.of(), spec);
		assertEquals(List.of(missing.toAbsolutePath().normalize()), matches.directories());
		assertTrue(matches.incomplete());
	}

	@Test
	void prefersTheCurrentStoreAddressToAnOutdatedProjectSpec() throws Exception {
		Path project = database("project", "ebsim-builtin:F16/c32768");
		Path spec = root.resolve("project.properties");
		ProjectDefaultDatabaseSpec.fromConfig(spec, new EmbeddingDatabaseConfig(project,
			"ebsim-builtin:Q8_0/c32768", 2)).save();
		assertTrue(EngineStopDatabases.find(target("cpu"), List.of(), spec).directories().isEmpty());
	}

	private static EngineStop.Target target(String device) {
		return new EngineStop.Target("b123-macos-arm64-" + device + "-Q8_0-c32768-f1",
			UUID.randomUUID().toString());
	}

	private Path database(String folder, String address) throws Exception {
		Path directory = Files.createDirectories(root.resolve(folder));
		Files.writeString(directory.resolve(LocalEmbeddingBsimStore.CONFIG_FILE_NAME),
			"serverAddress=" + address + "\ndimension=2\n");
		return directory;
	}
}
