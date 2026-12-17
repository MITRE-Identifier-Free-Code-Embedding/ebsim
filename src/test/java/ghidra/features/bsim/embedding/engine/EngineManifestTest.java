package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Consumer;
import java.util.zip.ZipFile;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.*;

import ghidra.features.bsim.embedding.identity.FingerprintManifest;

class EngineManifestTest {
	private static final String MODEL = "model-Q8_0.gguf";
	private static final String SERVER = "server.zip";
	private static final String FIRST = "runtime-first.zip";
	private static final String SECOND = "runtime-second.zip";
	private static final String SHA256 = "ab".repeat(32);

	@Test
	void acceptsSchema1WithoutParts() throws IOException {
		JsonObject json = manifest(false);
		// Python supplies null when the optional model platform keys are absent.
		file(json, 0).remove("os");
		file(json, 0).remove("arch");
		file(json, 0).remove("variant");
		json.addProperty("future_key", "ignored");
		EngineManifest manifest = parse(json);
		assertEquals(1, manifest.schemaVersion());
		assertEquals("synthetic", manifest.modelId());
		assertEquals("b12345", manifest.llamaCppTag());
		assertEquals(MODEL, manifest.defaultModelFile());
		ManifestFile model = manifest.modelFile("Q8_0").orElseThrow();
		assertEquals(new ManifestFile(MODEL, ManifestFile.Kind.MODEL, "gguf", "Q8_0",
			4_000_000_000L, SHA256, null, null, null, List.of()), model);
		assertTrue(manifest.modelFile("F16").isEmpty());
		ManifestFile server = manifest.server("windows", "x64", "cuda-12.4").orElseThrow();
		assertEquals(List.of(), manifest.partsOf(server));
		assertThrows(UnsupportedOperationException.class, () -> manifest.files().clear());
	}

	@Test
	void acceptsSchema2WithParts() throws IOException {
		EngineManifest manifest = parse(manifest(true));
		assertEquals(2, manifest.schemaVersion());
		ManifestFile server = manifest.server("windows", "x64", "cuda-12.4").orElseThrow();
		assertEquals(List.of(FIRST, SECOND), server.parts());
		assertEquals(List.of(FIRST, SECOND), partNames(manifest, server));
		assertThrows(UnsupportedOperationException.class, () -> server.parts().clear());
	}

	@Test
	void optionalCheckpointDoesNotChangeBuiltinInventory() throws IOException {
		JsonObject json = manifest(true);
		EngineManifest original = parse(json);
		JsonObject checkpoint = new JsonObject();
		checkpoint.addProperty("name", "BUSTA-IFCE-Qwen3-0.6B-safetensors.tar.gz");
		checkpoint.addProperty("format", "tar.gz");
		checkpoint.addProperty("size", 123L);
		checkpoint.addProperty("sha256", SHA256);
		json.add("hf_checkpoint", checkpoint);
		assertEquals(original, parse(json));
	}

	@Test
	void refusesUnknownSchemaVersion() {
		refuses(r -> r.remove("schema_version"));
		refuses(r -> r.addProperty("schema_version", 3));
		refuses(r -> r.addProperty("schema_version", 2.0));
		refuses(r -> r.addProperty("schema_version", true));
		refuses(r -> r.addProperty("schema_version", "2"));
	}

	@Test
	void refusesDuplicateNames() {
		refuses(r -> file(r, 2).addProperty("name", SERVER));
	}

	@Test
	void refusesUnsafeFileNames() {
		for (String name : List.of("../x", "a/b", "a\\b", "/x", "C:x", "x y", "x%2F",
			"x\n", "caf\u00e9.zip", ".", "..", "x.", "con.zip", "NUL", "cOm0.tar.gz",
			"LPT9.zip")) {
			JsonObject json = manifest(false);
			file(json, 1).addProperty("name", name);
			IOException failure = assertThrows(IOException.class, () -> parse(json), name);
			assertTrue(failure.getMessage().contains("file name"), failure.getMessage());
		}
	}

	@Test
	void escapesNonPrintableCharactersInInvalidFileNames() {
		JsonObject json = manifest(false);
		file(json, 1).addProperty("name", "server\u007f\u202e\u2028.zip");
		IOException failure = assertThrows(IOException.class, () -> parse(json));
		assertTrue(failure.getMessage().contains("server\\u007f\\u202e\\u2028.zip"),
			failure.getMessage());
	}

	@Test
	void capsEscapedFileNameDiagnosticWithoutSplittingAnEscape() {
		JsonObject json = manifest(false);
		file(json, 1).addProperty("name", "server-" + "\u202e".repeat(1000) + ".zip");
		IOException failure = assertThrows(IOException.class, () -> parse(json));
		String prefix = "Engine manifest refused: file name must be a single portable path component: ";
		assertTrue(failure.getMessage().startsWith(prefix));
		String displayedName = failure.getMessage().substring(prefix.length());
		assertTrue(displayedName.length() <= 80);
		assertTrue(displayedName.matches("\"server-(?:\\\\u202e)+\\.\\.\\.\""), displayedName);
	}

	@Test
	void acceptsAllowlistedFileNameCharacters() throws IOException {
		JsonObject json = manifest(false);
		String name = "Server_1.2+cpu-x64.zip";
		file(json, 1).addProperty("name", name);
		assertEquals(name, parse(json).server("windows", "x64", "cuda-12.4").orElseThrow().name());
	}

	@Test
	void refusesTwoServersForOnePlatform() {
		refuses(r -> {
			JsonObject other = file(r, 1).deepCopy();
			other.remove("parts");
			other.addProperty("name", "other.zip");
			files(r).add(other);
		});
	}

	@Test
	void refusesPartWithAnotherPlatform() {
		for (String key : List.of("os", "arch", "variant")) {
			refuses(r -> file(r, 2).addProperty(key, "other"));
		}
	}

	@Test
	void refusesUnreferencedPart() {
		refuses(r -> file(r, 1).getAsJsonArray("parts").remove(0));
	}

	@Test
	void refusesSha256ThatIsNotExactly64LowercaseHexCharacters() {
		refuses(r -> file(r, 1).addProperty("sha256", "AB".repeat(32)));
		refuses(r -> file(r, 1).addProperty("sha256", "ab"));
		refuses(r -> file(r, 1).addProperty("sha256", SHA256 + "a"));
		refuses(r -> file(r, 1).addProperty("sha256", "zz".repeat(32)));
		refuses(r -> file(r, 1).addProperty("sha256", SHA256 + "\n"));
	}

	@Test
	void refusesNonPositiveSize() {
		refuses(r -> file(r, 1).addProperty("size", 0));
		refuses(r -> file(r, 1).addProperty("size", -1));
		refuses(r -> file(r, 1).addProperty("size", "1"));
		refuses(r -> file(r, 1).addProperty("size", 1.0));
		refuses(r -> file(r, 1).addProperty("size", true));
		refuses(r -> file(r, 1).addProperty("size", new java.math.BigInteger("9223372036854775808")));
	}

	@Test
	void refusesDefaultModelNotListed() {
		refuses(r -> r.addProperty("default_model_file", "missing.gguf"));
		refuses(r -> r.addProperty("default_model_file", SERVER));
	}

	@Test
	void serverLookupIgnoresParts() throws IOException {
		EngineManifest manifest = parse(manifest(true));
		assertEquals(SERVER, manifest.server("windows", "x64", "cuda-12.4").orElseThrow().name());
		assertTrue(manifest.server("windows", "x64", "cpu").isEmpty());
	}

	@Test
	void refusesPartsKeyOutsideSchema2ServerOrWithoutNames() {
		refuses(r -> r.addProperty("schema_version", 1));
		refuses(r -> {
			r.addProperty("schema_version", 1);
			file(r, 1).remove("parts");
		});
		refuses(r -> file(r, 0).add("parts", new JsonArray()));
		refuses(r -> file(r, 2).add("parts", JsonNull.INSTANCE));
		refuses(r -> file(r, 1).add("parts", JsonNull.INSTANCE));
		refuses(r -> file(r, 1).add("parts", new JsonArray()));
		refuses(r -> file(r, 1).getAsJsonArray("parts").set(0, new JsonPrimitive("")));
	}

	@Test
	void refusesPartNamedTwiceOrWithTheWrongKind() {
		refuses(r -> file(r, 1).getAsJsonArray("parts").add(FIRST));
		refuses(r -> file(r, 1).getAsJsonArray("parts").add("missing.zip"));
		refuses(r -> file(r, 1).getAsJsonArray("parts").add(MODEL));
		refuses(r -> {
			JsonObject other = file(r, 1).deepCopy();
			other.addProperty("name", "other.zip");
			other.addProperty("os", "linux");
			files(r).add(other);
		});
	}

	@Test
	void reportsUnknownPartsAsCheckedErrors() throws IOException {
		EngineManifest withParts = parse(manifest(true));
		ManifestFile foreign = withParts.server("windows", "x64", "cuda-12.4").orElseThrow();
		EngineManifest withoutParts = parse(manifest(false));
		IOException failure = assertThrows(IOException.class, () -> withoutParts.partsOf(foreign));
		assertTrue(failure.getMessage().contains(FIRST), failure.getMessage());
	}

	@Test
	void refusesInvalidFileFields() {
		refuses(r -> file(r, 0).remove("quant"));
		refuses(r -> file(r, 0).add("quant", JsonNull.INSTANCE));
		refuses(r -> file(r, 0).addProperty("os", "windows"));
		refuses(r -> file(r, 0).addProperty("arch", "x64"));
		refuses(r -> file(r, 0).addProperty("variant", "cpu"));
		refuses(r -> file(r, 1).addProperty("quant", "Q8_0"));
		for (String key : List.of("os", "variant")) {
			refuses(r -> file(r, 1).remove(key));
			refuses(r -> file(r, 1).add(key, JsonNull.INSTANCE));
		}
		refuses(r -> file(r, 2).addProperty("quant", "Q8_0"));
		refuses(r -> file(r, 2).remove("arch"));
		refuses(r -> file(r, 1).addProperty("variant", ""));
		refuses(r -> file(r, 1).addProperty("format", false));
		refuses(r -> file(r, 1).addProperty("kind", "license"));
		refuses(r -> file(r, 1).addProperty("name", ""));
	}

	@Test
	void validatesTheRestOfTheManifestLikeTheToolkit() throws IOException {
		// Python reads numbers as doubles when checking finiteness, even if they overflow float32.
		JsonObject json = manifest(true);
		vector(json).set(0, new JsonPrimitive(1e39));
		assertEquals(MODEL, parse(json).defaultModelFile());

		refuses(r -> r.remove("gguf_version"));
		refuses(r -> r.addProperty("llama_cpp_tag", ""));
		refuses(r -> model(r).addProperty("pooling", false));
		refuses(r -> model(r).addProperty("normalize", 1));
		refuses(r -> model(r).addProperty("context_length", 0));
		refuses(r -> model(r).addProperty("dimension", 2.0));
		refuses(r -> fingerprint(r).add("probes", new JsonArray()));
		refuses(r -> fingerprint(r).getAsJsonArray("probes").set(0, new JsonPrimitive(1)));
		refuses(r -> fingerprint(r).getAsJsonArray("vectors").add(new JsonArray()));
		refuses(r -> vector(r).remove(0));
		refuses(r -> vector(r).set(0, JsonNull.INSTANCE));
		refuses(r -> vector(r).set(0, new JsonPrimitive("1")));
		refuses(r -> fingerprint(r).addProperty("threshold", 0));
		refuses(r -> fingerprint(r).addProperty("threshold", 1.01));
		refuses(r -> fingerprint(r).addProperty("threshold", "1"));
	}

	@Test
	void refusesMalformedJson() {
		String json = manifest(true).toString();
		for (String invalid : List.of("/*comment*/" + json, json + "{}", "\uFEFF" + json,
			json.replace("true", "TRUE"), json.replace("synthetic", "syn\\'thetic"),
			json.replace("synthetic", "syn\tthetic"))) {
			assertThrows(IOException.class, () -> EngineManifest.parse(invalid));
		}
	}

	@Test
	void shippedRetriesFailuresAndCachesTheFirstSuccessfulOverride(@TempDir Path dir)
			throws IOException {
		String property = FingerprintManifest.MANIFEST_PROPERTY;
		String prior = System.getProperty(property);
		Path override = dir.resolve("manifest.json");
		System.setProperty(property, override.toString());
		try {
			assertThrows(IOException.class, EngineManifest::shipped);
			JsonObject json = manifest(true);
			Files.writeString(override, json.toString());
			IOException shortFingerprint = assertThrows(IOException.class, EngineManifest::shipped);
			assertTrue(shortFingerprint.getMessage().contains("fingerprint has 1 probes"),
				shortFingerprint.getMessage());

			JsonArray probes = fingerprint(json).getAsJsonArray("probes");
			JsonArray vectors = fingerprint(json).getAsJsonArray("vectors");
			for (int i = 1; i < FingerprintManifest.PUBLISHED_PROBE_COUNT; i++) {
				probes.add("probe " + i);
				vectors.add(vector(json).deepCopy());
			}
			model(json).addProperty("id", "");
			Files.writeString(override, json.toString());
			assertThrows(IOException.class, EngineManifest::shipped);

			model(json).addProperty("id", "test-model");
			String text = json.toString();
			Files.writeString(override, text);
			EngineManifest loaded = EngineManifest.shipped();
			assertEquals(MODEL, loaded.defaultModelFile());
			assertEquals(FingerprintManifest.parse(text).modelId(), loaded.modelId());
			Files.writeString(override, "invalid");
			assertSame(loaded, EngineManifest.shipped());
		}
		finally {
			EngineManifest.resetShippedForTests();
			if (prior == null) {
				System.clearProperty(property);
			}
			else {
				System.setProperty(property, prior);
			}
		}
	}

	@Test
	@Tag("packaged-manifest")
	void shippedManifestListsEveryPlatformTheSelectorNeeds() throws IOException {
		String path = System.getProperty("ebsim.extensionZip");
		assertNotNull(path, "buildExtension must supply the archive path in ebsim.extensionZip");
		EngineManifest manifest;
		try (ZipFile zip = new ZipFile(path)) {
			var entry = zip.getEntry("BSimEmbedding/data/fingerprint/manifest.json");
			assertNotNull(entry);
			try (var in = zip.getInputStream(entry)) {
				manifest = EngineManifest.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
			}
		}
		assertEquals(2, manifest.schemaVersion());
		assertServer(manifest, "macos", "arm64", "cpu", "llama-b12651-bin-macos-arm64.tar.gz");
		assertServer(manifest, "macos", "x64", "cpu", "llama-b12651-bin-macos-x64.tar.gz");
		assertServer(manifest, "linux", "x64", "cpu", "llama-b12651-bin-ubuntu-x64.tar.gz");
		assertServer(manifest, "linux", "x64", "cuda-12.8",
			"llama-b12651-bin-ubuntu-cuda-12.8-x64.tar.gz",
			"cudart-llama-b12651-bin-ubuntu-cuda-12.8-x64.tar.gz");
		assertServer(manifest, "linux", "arm64", "cpu", "llama-b12651-bin-ubuntu-arm64.tar.gz");
		assertServer(manifest, "windows", "x64", "cpu", "llama-b12651-bin-win-cpu-x64.zip");
		assertServer(manifest, "windows", "x64", "cuda-12.4", "llama-b12651-bin-win-cuda-12.4-x64.zip",
			"cudart-llama-bin-win-cuda-12.4-x64.zip");
		assertServer(manifest, "windows", "arm64", "cpu", "llama-b12651-bin-win-cpu-arm64.zip");
		ManifestFile defaultModel = manifest.modelFile(EngineDefaults.DEFAULT_MODEL_QUANT).orElseThrow();
		assertEquals("BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf", defaultModel.name());
		assertEquals(manifest.defaultModelFile(), defaultModel.name());
		String cpuQuant = EngineDefaults.defaultModelQuant(
			new EngineBuild("linux", "x64", "cpu", EngineBuild.Accelerator.CPU));
		assertEquals("BUSTA-IFCE-Qwen3-0.6B-F16.gguf",
			manifest.modelFile(cpuQuant).orElseThrow().name());
	}

	private static void assertServer(EngineManifest manifest, String os, String arch, String variant,
			String expectedName, String... expectedParts) throws IOException {
		ManifestFile server = manifest.server(os, arch, variant).orElseThrow();
		assertEquals(expectedName, server.name());
		assertEquals(List.of(expectedParts), partNames(manifest, server));
	}

	private static List<String> partNames(EngineManifest manifest, ManifestFile server)
			throws IOException {
		return manifest.partsOf(server).stream().map(ManifestFile::name).toList();
	}

	private static void refuses(Consumer<JsonObject> change) {
		JsonObject json = manifest(true);
		change.accept(json);
		assertThrows(IOException.class, () -> parse(json));
	}

	private static EngineManifest parse(JsonObject json) throws IOException {
		return EngineManifest.parse(json.toString());
	}

	private static JsonObject manifest(boolean withParts) {
		JsonObject json = JsonParser.parseString("""
			{
				"schema_version": 1,
				"model": {
					"id": "synthetic", "dimension": 2, "pooling": "mean",
					"normalize": true, "context_length": 32768
				},
				"llama_cpp_tag": "b12345", "gguf_version": "3",
				"fingerprint": {"probes": ["probe"], "vectors": [[1, 0.5]], "threshold": 0.995},
				"default_model_file": "model-Q8_0.gguf",
				"files": [
					{"name": "model-Q8_0.gguf", "kind": "model", "format": "gguf",
					 "quant": "Q8_0", "size": 4000000000, "os": null, "arch": null, "variant": null},
					{"name": "server.zip", "kind": "server", "format": "zip",
					 "quant": null, "size": 100, "os": "windows", "arch": "x64", "variant": "cuda-12.4"}
				]
			}
			""").getAsJsonObject();
		if (withParts) {
			json.addProperty("schema_version", 2);
			JsonObject server = file(json, 1);
			for (String name : List.of(SECOND, FIRST)) {
				JsonObject part = server.deepCopy();
				part.addProperty("kind", "server-part");
				part.addProperty("name", name);
				files(json).add(part);
			}
			JsonArray parts = new JsonArray();
			parts.add(FIRST);
			parts.add(SECOND);
			server.add("parts", parts);
		}
		for (JsonElement value : files(json)) {
			value.getAsJsonObject().addProperty("sha256", SHA256);
		}
		return json;
	}

	private static JsonArray files(JsonObject json) {
		return json.getAsJsonArray("files");
	}

	private static JsonObject file(JsonObject json, int index) {
		return files(json).get(index).getAsJsonObject();
	}

	private static JsonObject model(JsonObject json) {
		return json.getAsJsonObject("model");
	}

	private static JsonObject fingerprint(JsonObject json) {
		return json.getAsJsonObject("fingerprint");
	}

	private static JsonArray vector(JsonObject json) {
		return fingerprint(json).getAsJsonArray("vectors").get(0).getAsJsonArray();
	}
}
