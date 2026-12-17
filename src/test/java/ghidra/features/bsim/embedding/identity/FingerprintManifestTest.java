package ghidra.features.bsim.embedding.identity;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.*;


class FingerprintManifestTest {

	@Test
	void readsProbesVectorsAndThreshold() throws Exception {
		FingerprintManifest m = FingerprintManifest.parse(SyntheticManifest.json(7, 16, 1024, 0.995));
		assertEquals("BUSTA-IFCE-Qwen3-0.6B", m.modelId());
		assertEquals(1024, m.dimension());
		assertEquals(16, m.probes().size());
		assertEquals("int probe_15(int x) { return x + 15; }", m.probes().get(15));
		assertEquals(16, m.vectors().length);
		assertEquals(1024, m.vectors()[15].length);
		assertEquals(0.995, m.threshold());
	}

	@Test
	void vectorsAreReadAsWrittenFloat32Values() throws Exception {
		FingerprintManifest m = FingerprintManifest.parse(SyntheticManifest.json(7, 16, 1024, 0.995));
		float[][] expected = SyntheticManifest.vectors(7, 16, 1024);
		for (int i = 0; i < expected.length; i++) {
			assertArrayEquals(expected[i], m.vectors()[i], "probe " + i);
		}
	}

	@Test
	void readsAWrittenFile(@TempDir Path dir) throws Exception {
		Path file = SyntheticManifest.write(dir, SyntheticManifest.json(3, 16, 8, 0.995));
		FingerprintManifest m = FingerprintManifest.parse(Files.readString(file));
		assertEquals(8, m.dimension());
		assertEquals(16, m.probes().size());
	}

	@Test
	void probesAreUnmodifiable() throws Exception {
		FingerprintManifest m = FingerprintManifest.parse(SyntheticManifest.json(7, 2, 4, 0.995));
		assertThrows(UnsupportedOperationException.class, () -> m.probes().add("x"));
	}

	@Test
	void acceptsUnknownExtraKeysAndThresholdOne() throws Exception {
		JsonObject root = SyntheticManifest.object(7, 16, 8, 1.0);
		root.addProperty("future_key", "kept for later readers");
		root.getAsJsonObject("model").add("extra", new JsonArray());
		root.getAsJsonObject("fingerprint").addProperty("note", 3);
		FingerprintManifest m = FingerprintManifest.parse(root.toString());
		assertEquals(1.0, m.threshold());
	}

	@Test
	void acceptsWhitespaceAndIntegerVectorValues() throws Exception {
		String json = "{ \"schema_version\" : 1,\n \"model\": {\"id\": \"m\", \"dimension\": 2},\n" +
			" \"fingerprint\": {\"probes\": [\"a\"], \"vectors\": [[1, -0.5e-3]], " +
			"\"threshold\": 0.995} }\n";
		FingerprintManifest m = FingerprintManifest.parse(json);
		assertArrayEquals(new float[] { 1f, -0.5e-3f }, m.vectors()[0]);
	}

	@Test
	void refusesSchemaVersionsSpelledAsNonIntegers() {
		String good = SyntheticManifest.json(7, 2, 4, 0.995);
		assertTrue(good.contains("\"schema_version\":1,"));
		for (String version : List.of("1.0", "1e0", "10e-1", "2.0", "2e0")) {
			refusedText("schema_version " + version, "unsupported schema_version " + version,
				good.replace("\"schema_version\":1,", "\"schema_version\":" + version + ","));
		}
		assertEquals(Set.of(1, 2), FingerprintManifest.SUPPORTED_SCHEMA_VERSIONS);
	}

	@Test
	void schemaVersion2IsAccepted() throws IOException {
		JsonObject root = SyntheticManifest.object(7, 2, 4, 0.995);
		FingerprintManifest schema1 = FingerprintManifest.parse(root.toString());
		root.addProperty("schema_version", 2);
		assertEquals(schema1, FingerprintManifest.parse(root.toString()));
	}

	@Test
	void refusesContractViolations() {
		// The cases the issue names.
		refused("schema_version 3", "unsupported schema_version 3",
			r -> r.addProperty("schema_version", 3));
		refused("15 vectors for 16 probes", "fingerprint has 15 vectors for 16 probes",
			r -> vectors(r).remove(15));
		refused("a vector of 1023 values", "fingerprint vector 3 has length 1023",
			r -> vectors(r).get(3).getAsJsonArray().remove(0));
		refused("a null value", "fingerprint vector 3 must hold only finite numbers",
			r -> vectors(r).get(3).getAsJsonArray().set(5, JsonNull.INSTANCE));
		refusedText("a NaN token", "unexpected literal 'NaN'",
			SyntheticManifest.json(7, 16, 1024, 0.995).replaceFirst("\"vectors\":\\[\\[[^,]+",
				"\"vectors\":[[NaN"));
		refused("threshold 0", THRESHOLD, r -> fingerprint(r).addProperty("threshold", 0));
		refused("threshold 1.5", THRESHOLD, r -> fingerprint(r).addProperty("threshold", 1.5));
		refused("empty probe string", "fingerprint probe 4 must be a non-empty string",
			r -> probes(r).set(4, new JsonPrimitive("")));
		refused("missing fingerprint", "the manifest is missing 'fingerprint'",
			r -> r.remove("fingerprint"));
	}

	@Test
	void refusesOtherBrokenValues() {
		refused("missing schema_version", "the manifest is missing 'schema_version'",
			r -> r.remove("schema_version"));
		refused("schema_version as a string", "unsupported schema_version \"1\"",
			r -> r.addProperty("schema_version", "1"));
		refused("schema_version true", "unsupported schema_version true",
			r -> r.addProperty("schema_version", true));
		refused("schema_version 1.5", "unsupported schema_version 1.5",
			r -> r.add("schema_version", number("1.5")));
		refused("missing model", "the manifest is missing 'model'", r -> r.remove("model"));
		refused("model not an object", "model must be a JSON object",
			r -> r.addProperty("model", "m"));
		refused("missing model id", "model is missing 'id'", r -> model(r).remove("id"));
		refused("empty model id", ID, r -> model(r).addProperty("id", ""));
		refused("model id a number", ID, r -> model(r).addProperty("id", 5));
		refused("dimension 0", DIMENSION, r -> model(r).addProperty("dimension", 0));
		refused("dimension -1", DIMENSION, r -> model(r).addProperty("dimension", -1));
		refused("dimension 1024.0", DIMENSION, r -> model(r).add("dimension", number("1024.0")));
		refusedText("dimension 1.024e3", DIMENSION, SyntheticManifest.json(7, 16, 1024, 0.995)
				.replace("\"dimension\":1024", "\"dimension\":1.024e3"));
		refused("dimension too large", DIMENSION,
			r -> model(r).add("dimension", number("4294968320")));
		refused("dimension a string", DIMENSION, r -> model(r).addProperty("dimension", "1024"));
		refused("missing probes", "fingerprint is missing 'probes'",
			r -> fingerprint(r).remove("probes"));
		refused("no probes", "fingerprint has no probes", r -> {
			fingerprint(r).add("probes", new JsonArray());
			fingerprint(r).add("vectors", new JsonArray());
		});
		refused("probes a string", "probes must be a list",
			r -> fingerprint(r).addProperty("probes", "abc"));
		refused("a probe that is a number", "fingerprint probe 2 must be a non-empty string",
			r -> probes(r).set(2, new JsonPrimitive(7)));
		refused("a null probe", "fingerprint probe 2 must be a non-empty string",
			r -> probes(r).set(2, JsonNull.INSTANCE));
		refused("missing vectors", "fingerprint is missing 'vectors'",
			r -> fingerprint(r).remove("vectors"));
		refused("17 vectors for 16 probes", "fingerprint has 17 vectors for 16 probes",
			r -> vectors(r).add(vectors(r).get(0)));
		refused("a vector that is not an array", "fingerprint vector 1 must be a list",
			r -> vectors(r).set(1, new JsonPrimitive(1)));
		refused("a vector of 1025 values", "fingerprint vector 0 has length 1025",
			r -> vectors(r).get(0).getAsJsonArray().add(0.5));
		refused("a value as a string", VALUES, r -> vectors(r).get(0).getAsJsonArray()
				.set(0, new JsonPrimitive("0.5")));
		refused("a value true", VALUES, r -> vectors(r).get(0).getAsJsonArray()
				.set(0, new JsonPrimitive(true)));
		refused("a value too large for a double", VALUES,
			r -> vectors(r).get(0).getAsJsonArray().set(0, number("1e400")));
		refused("a value too large for a float", VALUES,
			r -> vectors(r).get(0).getAsJsonArray().set(0, number("1e39")));
		refused("missing threshold", "fingerprint is missing 'threshold'",
			r -> fingerprint(r).remove("threshold"));
		refused("threshold negative", THRESHOLD,
			r -> fingerprint(r).addProperty("threshold", -0.5));
		refused("threshold just above 1", THRESHOLD,
			r -> fingerprint(r).add("threshold", number("1.0000001")));
		refused("threshold a string", THRESHOLD,
			r -> fingerprint(r).addProperty("threshold", "0.995"));
		refused("threshold true", THRESHOLD, r -> fingerprint(r).addProperty("threshold", true));
	}

	@Test
	void refusesSchemaVersionsBeyondNumberLimits() {
		// Gson 2.13 refuses to turn these into a BigDecimal; the reader must still answer with
		// an IOException. Python reads them as inf and 0.0, neither equal to 1.
		String good = SyntheticManifest.json(7, 2, 4, 0.995);
		for (String version : new String[] { "1e999999999", "1e-999999999", "1E+400" }) {
			refusedText("schema_version " + version, "unsupported schema_version " + version,
				good.replace("\"schema_version\":1,", "\"schema_version\":" + version + ","));
		}
		// Gson's reader refuses a number literal of 1024 or more characters as a syntax error;
		// what matters is that the answer is an IOException, never a runtime exception.
		for (String version : new String[] { "1" + "0".repeat(20000),
			"0." + "0".repeat(20000) + "1" }) {
			refusedText("schema_version of " + version.length() + " characters", NOT_JSON,
				good.replace("\"schema_version\":1,", "\"schema_version\":" + version + ","));
		}
		refused("dimension of 20000 digits", NOT_JSON,
			r -> model(r).add("dimension", number("1" + "0".repeat(19999))));
		refused("dimension of 11 digits", DIMENSION,
			r -> model(r).add("dimension", number("21474836470")));
		refused("dimension 2^31", DIMENSION, r -> model(r).add("dimension", number("2147483648")));
	}

	@Test
	void refusesTextThatIsNotOneJsonObject() {
		String good = SyntheticManifest.json(7, 2, 4, 0.995);
		refusedText("null text", "there is no text", null);
		refusedText("empty text", NOT_JSON, "");
		refusedText("an array", "the manifest must be a JSON object", "[" + good + "]");
		refusedText("the literal null", "the manifest must be a JSON object", "null");
		refusedText("truncated", NOT_JSON, good.substring(0, good.length() - 1));
		refusedText("trailing garbage", "unexpected literal 'x'", good + " x");
		refusedText("trailing number", NOT_JSON, good + " 1");
		refusedText("two objects", NOT_JSON, good + good);
		refusedText("an Infinity token", "unexpected literal 'Infinity'",
			good.replaceFirst("\"vectors\":\\[\\[[^,]+", "\"vectors\":[[Infinity"));
		refusedText("a -Infinity token", "unexpected literal 'Infinity'",
			good.replaceFirst("\"vectors\":\\[\\[[^,]+", "\"vectors\":[[-Infinity"));
		refusedText("a comment", "unexpected character '/'", good.replaceFirst("\\{", "{/* c */"));
		refusedText("single quotes", "unexpected character '''",
			good.replace("\"BUSTA-IFCE-Qwen3-0.6B\"", "'BUSTA-IFCE-Qwen3-0.6B'"));
	}

	@Test
	void refusesWhatPythonJsonRefuses() {
		// Ghidra 12.0 bundles Gson 2.9.0, whose strict reader still accepts these (Gson's later
		// LEGACY_STRICT). Python's json.loads refuses each one.
		String good = SyntheticManifest.json(7, 2, 4, 0.995);
		String probe = "int probe_0(int x) { return x + 0; }";
		assertTrue(good.contains(probe));
		refusedText("a raw control character in a probe", "control character U+0001 in a string",
			good.replace(probe, "a\u0001b"));
		refusedText("a raw tab in a probe", "control character U+0009 in a string",
			good.replace(probe, "a\tb"));
		refusedText("a raw NUL in an unknown key", "control character U+0000 in a string",
			good.replace("\"llama_cpp_tag\"", "\"llama\u0000tag\""));
		refusedText("a byte order mark", "byte order mark", "\uFEFF" + good);
		refusedText("NULL in an unknown key", "unexpected literal 'NULL'",
			good.replace("\"os\":null", "\"os\":NULL"));
		refusedText("TRUE in an unknown key", "unexpected literal 'TRUE'",
			good.replace("\"normalize\":true", "\"normalize\":TRUE"));
		refusedText("False in an unknown key", "unexpected literal 'False'",
			good.replace("\"normalize\":true", "\"normalize\":False"));
		refusedText("an escaped single quote", "invalid escape '\\''",
			good.replace(probe, "a\\'b"));
		refusedText("an escaped line feed", "invalid escape '\\U+000A'",
			good.replace(probe, "a\\\nb"));
		refusedText("a short unicode escape", "invalid escape '\\u12G4'",
			good.replace(probe, "a\\u12G4b"));
		refusedText("a unicode escape cut by the end", "invalid escape '\\u12'",
			"{\"a\":\"\\u12");
		refusedText("nesting 100 deep in an unknown key", "nested deeper than 64",
			good.replace("\"gguf_version\":\"0.19.0\"",
				"\"deep\":" + "[".repeat(100) + "]".repeat(100) + ",\"gguf_version\":\"0.19.0\""));
		refusedText("nesting 100000 deep", "nested deeper than 64", "[".repeat(100000));
	}

	@Test
	void acceptsValidEscapesAndUnicodeInStrings() throws Exception {
		String good = SyntheticManifest.json(7, 2, 4, 0.995);
		String probe = "int probe_0(int x) { return x + 0; }";
		String escaped = "a\\\"b\\\\c\\/d\\be\\ff\\ng\\rh\\ti\\u00e9j\\uD83D\\uDE00k";
		FingerprintManifest m = FingerprintManifest.parse(good.replace(probe, escaped));
		assertEquals("a\"b\\c/d\be\ff\ng\rh\ti\u00E9j\uD83D\uDE00k", m.probes().get(0));
		// Raw non-ASCII, U+007F and U+2028 are allowed inside a JSON string.
		String raw = "x\u00E9\u007f\u2028\u4E2D\uD83D\uDE00y";
		assertEquals(raw, FingerprintManifest.parse(good.replace(probe, raw)).probes().get(0));
	}

	@Test
	void nestingLimitIsExactly64Levels() throws Exception {
		assertEquals(64, FingerprintManifest.MAX_DEPTH);
		// The root object is level 1, so 63 arrays in an unknown key reach exactly 64 levels.
		FingerprintManifest.parse(nested(63));
		refusedText("65 levels", "nested deeper than 64", nested(64));
	}

	@Test
	void numberLiteralLimitIsBelow1024Characters() throws Exception {
		// Documented limit: Gson's reader (2.9.0 and 2.13.2) refuses a number literal of 1024 or
		// more characters. A fingerprint value never comes close.
		String good = SyntheticManifest.json(7, 2, 4, 0.995);
		String first = "\"vectors\":\\[\\[[^,]+";
		String longest = "0." + "0".repeat(1020) + "1";
		assertEquals(1023, longest.length());
		FingerprintManifest.parse(good.replaceFirst(first, "\"vectors\":[[" + longest));
		String tooLong = "0." + "0".repeat(1021) + "1";
		assertEquals(1024, tooLong.length());
		refusedText("a number of 1024 characters", NOT_JSON,
			good.replaceFirst(first, "\"vectors\":[[" + tooLong));
	}

	/** A valid manifest with an unknown key nesting {@code arrays} arrays inside the root. */
	private static String nested(int arrays) {
		return SyntheticManifest.json(7, 2, 4, 0.995).replace("\"gguf_version\":\"0.19.0\"",
			"\"deep\":" + "[".repeat(arrays) + "]".repeat(arrays) + ",\"gguf_version\":\"0.19.0\"");
	}

	@Test
	void manifestMatchesWithoutCopyingItsVectors() throws Exception {
		FingerprintManifest m = FingerprintManifest.parse(SyntheticManifest.json(7, 16, 64, 0.995));
		float[][] same = SyntheticManifest.vectors(7, 16, 64);
		float[][] other = SyntheticManifest.vectors(8, 16, 64);
		assertTrue(m.matches(same));
		assertFalse(m.matches(other));
		assertFalse(m.matches(null));
		assertArrayEquals(FingerprintMatcher.cosines(same, other), m.cosines(other));

		// The manifest's own threshold decides.
		float[][] nearlySame = SyntheticManifest.vectors(7, 16, 64);
		nearlySame[3][0] += 0.05f;
		double cosine = FingerprintMatcher.cosines(same, nearlySame)[3];
		assertTrue(cosine < 1.0 && cosine > 0.99);
		assertTrue(new FingerprintManifest("m", 64, m.probes(), same, cosine).matches(nearlySame));
		assertFalse(
			new FingerprintManifest("m", 64, m.probes(), same, Math.nextUp(cosine))
					.matches(nearlySame));
	}

	@Test
	void vectorsCannotBeChangedFromOutside() throws Exception {
		FingerprintManifest m = FingerprintManifest.parse(SyntheticManifest.json(7, 2, 4, 0.995));
		float before = m.vectors()[0][0];
		m.vectors()[0][0] = 42f;
		m.vectors()[1] = new float[] { 1f };
		assertEquals(before, m.vectors()[0][0]);
		assertEquals(4, m.vectors()[1].length);

		float[][] given = { { 1f, 2f } };
		FingerprintManifest built =
			new FingerprintManifest("m", 2, List.of("p"), given, 0.995);
		given[0][0] = 9f;
		assertEquals(1f, built.vectors()[0][0]);
	}

	@Test
	void equalManifestsAreEqual() throws Exception {
		String json = SyntheticManifest.json(7, 2, 4, 0.995);
		FingerprintManifest a = FingerprintManifest.parse(json);
		FingerprintManifest b = FingerprintManifest.parse(json);
		assertEquals(a, b);
		assertEquals(a.hashCode(), b.hashCode());
		assertNotEquals(a, FingerprintManifest.parse(SyntheticManifest.json(8, 2, 4, 0.995)));
		assertNotEquals(a, FingerprintManifest.parse(SyntheticManifest.json(7, 2, 4, 0.996)));
	}

	@Test
	void equalsToleratesANullModelId() {
		float[][] vectors = { { 1f } };
		FingerprintManifest a = new FingerprintManifest(null, 1, List.of("p"), vectors, 0.5);
		FingerprintManifest b = new FingerprintManifest(null, 1, List.of("p"), vectors, 0.5);
		FingerprintManifest named = new FingerprintManifest("m", 1, List.of("p"), vectors, 0.5);
		assertEquals(a, b);
		assertEquals(a.hashCode(), b.hashCode());
		assertNotEquals(a, named);
		assertNotEquals(named, a);
		assertNotEquals(a, null);
	}

	private static final String NOT_JSON = "Fingerprint manifest is not valid JSON";
	private static final String ID = "model id must be a non-empty string";
	private static final String DIMENSION = "model dimension must be an integer above 0";
	private static final String VALUES = "fingerprint vector 0 must hold only finite numbers";
	private static final String THRESHOLD = "fingerprint threshold must be a number in (0, 1]";

	private static void refused(String what, String reason, Consumer<JsonObject> mutation) {
		JsonObject root = SyntheticManifest.object(7, 16, 1024, 0.995);
		mutation.accept(root);
		refusedText(what, reason, root.toString());
	}

	@Test
	void shippedReadsThePropertyPath(@TempDir Path dir) throws Exception {
		Path file = SyntheticManifest.write(dir, SyntheticManifest.json(3, 16, 8, 0.995));
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, file.toString());
		try {
			assertEquals(16, FingerprintManifest.shipped().probes().size());
		}
		finally {
			clearShipped();
		}
	}

	@Test
	void shippedRejectsMalformedUtf8(@TempDir Path dir) throws IOException {
		String json = SyntheticManifest.json(3, 16, 8, 0.995);
		byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
		// An invalid UTF-8 byte inside a string would be valid JSON after replacement.
		int offset = json.indexOf("BUSTA-IFCE");
		assertTrue(offset >= 0);
		bytes[offset] = (byte) 0xff;
		Path file = Files.write(dir.resolve("manifest.json"), bytes);
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, file.toString());
		try {
			var failure = assertThrows(FingerprintManifest.FingerprintUnavailableException.class,
				FingerprintManifest::shipped);
			assertTrue(failure.getMessage().contains("not valid UTF-8"), failure.getMessage());
		}
		finally {
			clearShipped();
		}
	}

	@Test
	void shippedRequiresThePublishedProbeCount(@TempDir Path dir) {
		// parse() accepts any count, but a custom identity records exactly 16 probe vectors.
		Path file = SyntheticManifest.write(dir, SyntheticManifest.json(3, 2, 8, 0.995));
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, file.toString());
		try {
			FingerprintManifest.FingerprintUnavailableException e = assertThrows(
				FingerprintManifest.FingerprintUnavailableException.class,
				FingerprintManifest::shipped);
			assertEquals(UNREADABLE + " Reason: fingerprint has 2 probes, not 16", e.getMessage());
		}
		finally {
			clearShipped();
		}
	}

	@Test
	void missingManifestIsUnavailableNotAMismatch() {
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, "/nonexistent/manifest.json");
		try {
			FingerprintManifest.FingerprintUnavailableException e = assertThrows(
				FingerprintManifest.FingerprintUnavailableException.class,
				FingerprintManifest::shipped);
			assertEquals(UNAVAILABLE, e.getMessage());
		}
		finally {
			clearShipped();
		}
	}

	@Test
	void withoutThePropertyOrAGhidraApplicationTheManifestIsUnavailable() {
		// Unit tests run without an initialized Ghidra Application, so the module data lookup
		// fails; that must read as "no manifest", never escape as a RuntimeException.
		clearShipped();
		FingerprintManifest.FingerprintUnavailableException e = assertThrows(
			FingerprintManifest.FingerprintUnavailableException.class,
			FingerprintManifest::shipped);
		assertEquals(UNAVAILABLE, e.getMessage());
	}

	@Test
	void corruptManifestIsUnavailableAndSaysWhy(@TempDir Path dir) {
		Path file = SyntheticManifest.write(dir, "{\"schema_version\": 3}");
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, file.toString());
		try {
			FingerprintManifest.FingerprintUnavailableException e = assertThrows(
				FingerprintManifest.FingerprintUnavailableException.class,
				FingerprintManifest::shipped);
			assertTrue(e.getMessage().startsWith(UNREADABLE + " Reason: "), e.getMessage());
			assertTrue(e.getMessage().contains("unsupported schema_version 3"), e.getMessage());
			assertInstanceOf(IOException.class, e.getCause());
		}
		finally {
			clearShipped();
		}
	}

	@Test
	void unreadableManifestIsUnavailableAndSaysWhy(@TempDir Path dir) {
		// A directory exists but cannot be read as a file: a read failure, not a missing file.
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, dir.toString());
		try {
			FingerprintManifest.FingerprintUnavailableException e = assertThrows(
				FingerprintManifest.FingerprintUnavailableException.class,
				FingerprintManifest::shipped);
			assertTrue(e.getMessage().startsWith(UNREADABLE + " Reason: "), e.getMessage());
			assertInstanceOf(IOException.class, e.getCause());
			assertFalse(e.getCause() instanceof java.nio.file.NoSuchFileException);
		}
		finally {
			clearShipped();
		}
	}

	@Test
	void malformedPropertyPathIsUnavailable() {
		// Path.of refuses a NUL character with InvalidPathException, a RuntimeException.
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, "bad\0path/manifest.json");
		try {
			FingerprintManifest.FingerprintUnavailableException e = assertThrows(
				FingerprintManifest.FingerprintUnavailableException.class,
				FingerprintManifest::shipped);
			assertEquals(UNAVAILABLE, e.getMessage());
			assertInstanceOf(java.nio.file.InvalidPathException.class, e.getCause());
		}
		finally {
			clearShipped();
		}
	}

	@Test
	void shippedIsCachedAfterTheFirstSuccessfulLoad(@TempDir Path dir) throws Exception {
		Path file = SyntheticManifest.write(dir, SyntheticManifest.json(3, 16, 8, 0.995));
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, file.toString());
		try {
			FingerprintManifest first = FingerprintManifest.shipped();
			Files.delete(file);
			assertSame(first, FingerprintManifest.shipped());
		}
		finally {
			clearShipped();
		}
	}

	@Test
	void aFailedLoadIsNotCached(@TempDir Path dir) throws Exception {
		Path file = dir.resolve("manifest.json");
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, file.toString());
		try {
			assertThrows(FingerprintManifest.FingerprintUnavailableException.class,
				FingerprintManifest::shipped);
			SyntheticManifest.write(dir, SyntheticManifest.json(3, 16, 8, 0.995));
			assertEquals(8, FingerprintManifest.shipped().dimension());
		}
		finally {
			clearShipped();
		}
	}

	@Test
	void ebsimVersionIsDevOutsideAJar() {
		// Test classes load from a directory, which has no jar manifest to give a version.
		assertEquals("dev", EbsimVersion.current());
	}

	@Test
	void overrideWithoutReadPermissionIsUnreadable(@TempDir Path dir) throws Throwable {
		Path file = SyntheticManifest.write(dir, SyntheticManifest.json(3, 16, 8, 0.995));
		withoutReadPermission(file, () -> {
			System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, file.toString());
			try {
				assertUnreadable(assertThrows(
					FingerprintManifest.FingerprintUnavailableException.class,
					FingerprintManifest::shipped), file.toString());
			}
			finally {
				clearShipped();
			}
		});
	}

	@Test
	void moduleFileWithoutReadPermissionIsUnreadable(@TempDir Path dir) throws Throwable {
		// Ghidra finds the module file, but FileInputStream refuses it with a
		// FileNotFoundException ("Permission denied"); that is unreadable, not missing.
		Path file = SyntheticManifest.write(dir, SyntheticManifest.json(3, 16, 8, 0.995));
		withoutReadPermission(file, () -> assertUnreadable(assertThrows(
			FingerprintManifest.FingerprintUnavailableException.class,
			() -> FingerprintManifest.load(null, () -> moduleResource(file))),
			"data/fingerprint/manifest.json"));
	}

	@Test
	void moduleFileReadsWhenGhidraFindsIt(@TempDir Path dir) throws Exception {
		Path file = SyntheticManifest.write(dir, SyntheticManifest.json(3, 16, 8, 0.995));
		assertEquals(8, FingerprintManifest
				.load(null, () -> moduleResource(file)).dimension());
	}

	private static FingerprintManifest.ModuleResource moduleResource(Path file) {
		return new FingerprintManifest.ModuleResource("data/fingerprint/manifest.json",
			() -> new java.io.FileInputStream(file.toFile()));
	}

	@Test
	void moduleFileGhidraCannotFindIsMissing() {
		FingerprintManifest.FingerprintUnavailableException e = assertThrows(
			FingerprintManifest.FingerprintUnavailableException.class,
			() -> FingerprintManifest.load(null, () -> {
				throw new java.io.FileNotFoundException("no such module file");
			}));
		assertEquals(UNAVAILABLE, e.getMessage());
	}

	/** Runs {@code check} with {@code file} unreadable; skipped where that cannot be (root). */
	private static void withoutReadPermission(Path file, Executable check) throws Throwable {
		Set<java.nio.file.attribute.PosixFilePermission> before =
			Files.getPosixFilePermissions(file);
		Files.setPosixFilePermissions(file, Set.of());
		try {
			Assumptions.assumeFalse(Files.isReadable(file),
				"this user can read a file without read permission (root)");
			check.execute();
		}
		finally {
			Files.setPosixFilePermissions(file, before);
		}
	}

	private static void assertUnreadable(Exception e, String source) {
		assertTrue(e.getMessage().startsWith(UNREADABLE + " Reason: cannot read "),
			e.getMessage());
		assertTrue(e.getMessage().contains(source), e.getMessage());
		assertFalse(e.getMessage().contains("carries no"), e.getMessage());
	}

	private static final String UNREADABLE = "This EBSim build's fingerprint manifest cannot " +
		"be read or is not valid, so the server's model cannot be verified. Use an official build.";

	private static final String UNAVAILABLE = "This EBSim build carries no fingerprint " +
		"manifest, so the server's model cannot be verified. Use an official build.";

	private static void clearShipped() {
		System.clearProperty(FingerprintManifest.MANIFEST_PROPERTY);
		FingerprintManifest.resetShippedForTests();
	}

	/** Asserts an IOException whose message names {@code reason}, so each case proves its rule. */
	private static void refusedText(String what, String reason, String json) {
		IOException e =
			assertThrows(IOException.class, () -> FingerprintManifest.parse(json), what);
		assertTrue(e.getMessage().contains(reason),
			what + ": expected '" + reason + "' in: " + e.getMessage());
	}

	private static JsonObject model(JsonObject root) {
		return root.getAsJsonObject("model");
	}

	private static JsonObject fingerprint(JsonObject root) {
		return root.getAsJsonObject("fingerprint");
	}

	private static JsonArray probes(JsonObject root) {
		return fingerprint(root).getAsJsonArray("probes");
	}

	private static JsonArray vectors(JsonObject root) {
		return fingerprint(root).getAsJsonArray("vectors");
	}

	/** A JSON number written exactly as {@code text}. */
	private static JsonPrimitive number(String text) {
		return new JsonPrimitive(new BigDecimal(text));
	}
}
