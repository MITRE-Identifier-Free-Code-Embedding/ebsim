package ghidra.features.bsim.embedding.identity;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;

import com.google.gson.*;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

/**
 * The model's fingerprint as the published {@code manifest.json} states it: the model id and
 * dimension, the probe texts, one float32 reference vector per probe, and the cosine threshold a
 * server must reach on every probe (see {@link FingerprintMatcher}).
 *
 * <p>
 * {@link #parse(String)} checks only the fingerprint part of the manifest: the rules of
 * {@code tools/model-artifacts/README.md} ("Contract for consumers") for {@code schema_version},
 * {@code model.id}, {@code model.dimension} and {@code fingerprint}. It does not read or check
 * {@code files}, {@code default_model_file}, {@code llama_cpp_tag}, {@code gguf_version},
 * {@code model.pooling}, {@code model.normalize} or {@code model.context_length}; a reader that
 * downloads or runs the listed files (the built-in engine, #12) must validate those itself. Every
 * other key is ignored, so a manifest with keys added later still reads.
 *
 * <p>
 * The syntax must be what Python's {@code json.loads} accepts, minus {@code NaN} and
 * {@code Infinity} tokens: no comments, single quotes, byte order mark, raw control characters
 * or invalid escapes in strings, and {@code true}, {@code false} and {@code null} in lower case
 * only. Gson checks the structure; these rules are checked here because the Gson that Ghidra 12.0
 * bundles (2.9.0) has no fully strict mode. Two limits refuse valid JSON that no real manifest
 * comes near: nesting deeper than {@link #MAX_DEPTH} (64) levels, the root object being level 1,
 * and a number literal of 1024 or more characters (Gson's reader, 2.9.0 and 2.13.2, refuses it).
 *
 * <p>
 * A manifest is immutable: the constructor and {@link #vectors()} copy the vectors, and
 * {@link #equals(Object)} compares them by value. To compare a server's vectors, use
 * {@link #matches(float[][])} or {@link #cosines(float[][])}, which read the stored vectors
 * without copying them.
 *
 * @param modelId the published model id, non-empty
 * @param dimension the model's vector dimension, above 0
 * @param probes the probe texts, already trimmed, non-empty; unmodifiable
 * @param vectors one reference vector of {@code dimension} finite values per probe, in probe order
 * @param threshold the cosine every probe must reach, in (0, 1]
 */
public record FingerprintManifest(String modelId, int dimension, List<String> probes,
		float[][] vectors, double threshold) {

	/**
	 * System property naming a manifest file to use instead of the one packed into the extension,
	 * for tests and development builds.
	 */
	public static final String MANIFEST_PROPERTY = "ghidra.bsim.embedding.fingerprintManifest";

	/** The extension module that carries the manifest. */
	static final String MODULE = "BSimEmbedding";

	/** Where the build packs the manifest inside the module's {@code data/} folder. */
	static final String MODULE_DATA_PATH = "fingerprint/manifest.json";

	/** The manifest {@link #shipped()} loaded; null until a load succeeds. */
	private static volatile FingerprintManifest shipped;

	/**
	 * The number of probes in the published manifest ({@code probes/probes.json} of the model
	 * artifacts toolkit). A custom identity records one vector per probe, so it holds exactly this
	 * many. {@link #shipped()} requires it; {@link #parse(String)} does not, so unit tests can use
	 * smaller manifests.
	 */
	public static final int PUBLISHED_PROBE_COUNT = 16;

	/** The manifest schema versions this reader accepts; add a version here and nowhere else. */
	public static final Set<Integer> SUPPORTED_SCHEMA_VERSIONS = Set.of(1, 2);

	/**
	 * Deeper nesting is refused before Gson reads it (the manifest itself nests 4 levels); the root
	 * object is level 1.
	 */
	static final int MAX_DEPTH = 64;

	/** A JSON number with no fraction and no exponent, as Python's {@code json} reads an int. */
	private static final Pattern INTEGER = Pattern.compile("-?(0|[1-9][0-9]*)");

	/** Letter runs allowed outside strings: the three literals and a number's exponent mark. */
	private static final Set<String> WORDS = Set.of("true", "false", "null", "e", "E");

	private static final Pattern HEX4 = Pattern.compile("[0-9A-Fa-f]{4}");

	/** Characters other than letters allowed outside strings. */
	private static final String STRUCTURE = " \t\n\r{}[],:+-.0123456789";

	/** The longest value text an error message quotes. */
	private static final int QUOTED = 40;

	/** Reads any JSON value; the reader it is given decides how strict the syntax is. */
	private static final TypeAdapter<JsonElement> JSON = new Gson().getAdapter(JsonElement.class);

	public FingerprintManifest {
		probes = List.copyOf(probes);
		vectors = copy(Objects.requireNonNull(vectors, "vectors"));
	}

	/**
	 * The reference vectors. Each call copies all of them (16 x 1024 floats for the published
	 * model), so call it once and keep the result, never once per probe; {@link #matches} and
	 * {@link #cosines} need no copy.
	 *
	 * @return a copy; changing it never changes this manifest
	 */
	@Override
	public float[][] vectors() {
		return copy(vectors);
	}

	/**
	 * {@link FingerprintMatcher#cosines} of the candidate against this manifest's vectors, without
	 * copying them.
	 *
	 * @param candidate the server's vectors in probe order; may be null or shorter
	 * @return one cosine per probe, NaN where the candidate has no usable vector
	 */
	public double[] cosines(float[][] candidate) {
		return FingerprintMatcher.cosines(vectors, candidate);
	}

	/**
	 * {@link FingerprintMatcher#matches} of the candidate against this manifest's vectors and
	 * threshold, without copying the vectors.
	 *
	 * @param candidate the server's vectors in probe order
	 * @return true only when every probe's cosine is finite and at least {@link #threshold()}
	 */
	public boolean matches(float[][] candidate) {
		return FingerprintMatcher.matches(vectors, candidate, threshold);
	}

	@Override
	public boolean equals(Object other) {
		return other instanceof FingerprintManifest m && Objects.equals(modelId, m.modelId) &&
			dimension == m.dimension && probes.equals(m.probes) &&
			Arrays.deepEquals(vectors, m.vectors) &&
			Double.compare(threshold, m.threshold) == 0;
	}

	@Override
	public int hashCode() {
		return Objects.hash(modelId, dimension, probes, Arrays.deepHashCode(vectors), threshold);
	}

	@Override
	public String toString() {
		return "FingerprintManifest[modelId=" + modelId + ", dimension=" + dimension +
			", probes=" + probes.size() + ", threshold=" + threshold + "]";
	}

	/**
	 * Reads a manifest and checks its fingerprint part: {@code schema_version} is an integer equal
	 * to one of {@link #SUPPORTED_SCHEMA_VERSIONS}; {@code model.id} is a non-empty string;
	 * {@code model.dimension} is an integer above 0; {@code fingerprint.probes} is a non-empty list
	 * of non-empty strings; {@code fingerprint.vectors} holds one list of {@code dimension} finite
	 * numbers per probe; {@code fingerprint.threshold} is a number in (0, 1]. The text must be one
	 * strict JSON object (see the class comment).
	 *
	 * @param json the manifest text
	 * @return the fingerprint it states
	 * @throws IOException if the text is not one JSON object or breaks any rule above
	 */
	public static FingerprintManifest parse(String json) throws IOException {
		JsonObject root = parseJsonObject(json);

		JsonElement schema = require(root, "schema_version", "the manifest");
		if (!isSupportedSchema(schema)) {
			throw refused("unsupported schema_version " + quote(schema) +
				"; this reader supports " + SUPPORTED_SCHEMA_VERSIONS);
		}

		JsonObject model = object(require(root, "model", "the manifest"), "model");
		String modelId = nonEmptyString(require(model, "id", "model"), "model id");
		int dimension = positiveInt(require(model, "dimension", "model"), "model dimension");

		JsonObject fingerprint =
			object(require(root, "fingerprint", "the manifest"), "fingerprint");
		JsonArray probeArray = array(require(fingerprint, "probes", "fingerprint"), "probes");
		if (probeArray.size() == 0) {
			throw refused("fingerprint has no probes");
		}
		List<String> probes = new ArrayList<>(probeArray.size());
		for (int i = 0; i < probeArray.size(); i++) {
			probes.add(nonEmptyString(probeArray.get(i), "fingerprint probe " + i));
		}

		JsonArray vectorArray = array(require(fingerprint, "vectors", "fingerprint"), "vectors");
		if (vectorArray.size() != probes.size()) {
			throw refused("fingerprint has " + vectorArray.size() + " vectors for " +
				probes.size() + " probes");
		}
		float[][] vectors = new float[vectorArray.size()][];
		for (int i = 0; i < vectors.length; i++) {
			vectors[i] = vector(vectorArray.get(i), i, dimension);
		}

		JsonElement thresholdValue = require(fingerprint, "threshold", "fingerprint");
		double threshold = isNumber(thresholdValue) ? thresholdValue.getAsDouble() : Double.NaN;
		if (!(threshold > 0.0 && threshold <= 1.0)) {
			throw refused("fingerprint threshold must be a number in (0, 1], got " +
				quote(thresholdValue));
		}
		return new FingerprintManifest(modelId, dimension, probes, vectors, threshold);
	}

	/**
	 * The manifest this EBSim build carries: the file named by {@link #MANIFEST_PROPERTY} when that
	 * property is set and not empty, else {@code data/fingerprint/manifest.json} of the installed
	 * extension (packed there at build time). The first successful load is kept for the rest of the
	 * session; a failed load is not, so the next call tries again.
	 *
	 * @return the shipped manifest
	 * @throws FingerprintUnavailableException if there is no manifest, it cannot be read, or it is
	 *             not a valid manifest or has another number of probes than
	 *             {@link #PUBLISHED_PROBE_COUNT}; the server's model is then unverifiable, never
	 *             a mismatch
	 */
	public static FingerprintManifest shipped() throws FingerprintUnavailableException {
		FingerprintManifest loaded = shipped;
		if (loaded != null) {
			return loaded;
		}
		synchronized (FingerprintManifest.class) {
			if (shipped == null) {
				shipped = load();
			}
			return shipped;
		}
	}

	/** Forgets the cached {@link #shipped()} manifest, so the next call loads it again. */
	static void resetShippedForTests() {
		synchronized (FingerprintManifest.class) {
			shipped = null;
		}
	}

	private static FingerprintManifest load() throws FingerprintUnavailableException {
		return parseShipped(readShippedText());
	}

	/**
	 * Reads the manifest text for another manifest consumer, using the same override and module
	 * data file as {@link #shipped()}.
	 */
	public static String readShippedText() throws FingerprintUnavailableException {
		return readText(System.getProperty(MANIFEST_PROPERTY), () -> FingerprintModuleData.find());
	}

	/** Finds the manifest in the installed extension; fails when there is none. */
	interface ModuleFile {
		ModuleResource find() throws FileNotFoundException;
	}

	record ModuleResource(String name, InputSource open) {}

	@FunctionalInterface
	interface InputSource {
		InputStream open() throws IOException;
	}

	/**
	 * Loads the manifest from {@code override} when it is set and not empty, else from
	 * {@code moduleFile}. Not finding a file is "missing"; a file that is found but cannot be read
	 * or is not valid is "unreadable", with the reason.
	 */
	static FingerprintManifest load(String override, ModuleFile moduleFile)
			throws FingerprintUnavailableException {
		return parseShipped(readText(override, moduleFile));
	}

	/** Validates the fingerprint in the shipped text without reading or caching it. */
	public static FingerprintManifest parseShipped(String text)
			throws FingerprintUnavailableException {
		FingerprintManifest manifest;
		try {
			manifest = parse(text);
		}
		catch (IOException e) {
			throw FingerprintUnavailableException.unreadable(e.getMessage(), e);
		}
		// A custom identity records one vector per probe and holds exactly this many.
		int probes = manifest.probes().size();
		if (probes != PUBLISHED_PROBE_COUNT) {
			throw FingerprintUnavailableException.unreadable(
				"fingerprint has " + probes + " probes, not " + PUBLISHED_PROBE_COUNT, null);
		}
		return manifest;
	}

	private static String readText(String override, ModuleFile moduleFile)
			throws FingerprintUnavailableException {
		boolean useOverride = override != null && !override.isEmpty();
		byte[] bytes = useOverride ? readOverride(override) : readModuleFile(moduleFile);
		try {
			return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
		}
		catch (IOException e) {
			throw FingerprintUnavailableException.unreadable("the file is not valid UTF-8", e);
		}
	}

	private static byte[] readOverride(String override) throws FingerprintUnavailableException {
		Path path;
		try {
			path = Path.of(override);
		}
		catch (InvalidPathException e) {
			throw FingerprintUnavailableException.missing(e);
		}
		try {
			return Files.readAllBytes(path);
		}
		catch (NoSuchFileException e) {
			throw FingerprintUnavailableException.missing(e);
		}
		catch (IOException e) {
			throw FingerprintUnavailableException.unreadable(
				"cannot read " + override + ": " + e, e);
		}
	}

	private static byte[] readModuleFile(ModuleFile moduleFile)
			throws FingerprintUnavailableException {
		ModuleResource file;
		try {
			file = moduleFile.find();
		}
		catch (FileNotFoundException | RuntimeException e) {
			// Application fails with a RuntimeException when Ghidra is not initialized (unit tests,
			// plain Java tools): there is no extension, so no manifest.
			throw FingerprintUnavailableException.missing(e);
		}
		// Ghidra found the file, so any failure from here on (FileInputStream reports a denied
		// permission as FileNotFoundException) means it cannot be read, not that it is missing.
		try (InputStream in = file.open().open()) {
			return in.readAllBytes();
		}
		catch (IOException e) {
			throw FingerprintUnavailableException.unreadable(
				"cannot read the extension's " + file.name() + ": " + e, e);
		}
	}

	/**
	 * This EBSim build has no usable fingerprint manifest, so no server's model can be verified.
	 * This is never a mismatch: callers report it as "cannot verify", not "different model". The
	 * message is {@link #MISSING} when there is no manifest, or {@link #UNREADABLE} followed by
	 * " Reason: " and why when one was found but could not be read or was not valid.
	 */
	public static final class FingerprintUnavailableException extends IOException {
		private static final long serialVersionUID = 1L;

		/** The message when the build carries no manifest. */
		public static final String MISSING = "This EBSim build carries no fingerprint " +
			"manifest, so the server's model cannot be verified. Use an official build.";

		/** The first part of the message when a manifest is present but unusable. */
		public static final String UNREADABLE = "This EBSim build's fingerprint manifest " +
			"cannot be read or is not valid, so the server's model cannot be verified. Use an " +
			"official build.";

		private FingerprintUnavailableException(String message, Throwable cause) {
			super(message, cause);
		}

		static FingerprintUnavailableException missing(Throwable cause) {
			return new FingerprintUnavailableException(MISSING, cause);
		}

		static FingerprintUnavailableException unreadable(String reason, Throwable cause) {
			return new FingerprintUnavailableException(UNREADABLE + " Reason: " + reason, cause);
		}
	}

	private static boolean isSupportedSchema(JsonElement schema) {
		if (!isNumber(schema)) {
			return false;
		}
		String version = schema.getAsString();
		for (int supported : SUPPORTED_SCHEMA_VERSIONS) {
			if (version.equals(Integer.toString(supported))) {
				return true;
			}
		}
		return false;
	}

	/** Reads the manifest as one strict JSON object for a consumer to validate. */
	public static JsonObject parseJsonObject(String json) throws IOException {
		return object(readStrict(json), "the manifest");
	}

	private static JsonElement readStrict(String json) throws IOException {
		if (json == null) {
			throw refused("there is no text");
		}
		checkSyntax(json);
		// A new JsonReader is not lenient (no NaN or Infinity tokens, comments, single quotes or
		// unquoted strings) on every Gson version; JsonParser.parseString would read leniently.
		JsonElement element;
		boolean trailing;
		try (JsonReader reader = new JsonReader(new StringReader(json))) {
			element = JSON.read(reader);
			trailing = reader.peek() != JsonToken.END_DOCUMENT;
		}
		catch (JsonParseException | IllegalStateException | NumberFormatException |
				IOException e) {
			throw notJson(firstLine(e));
		}
		if (trailing) {
			throw notJson("text follows the JSON value");
		}
		return element;
	}

	/**
	 * Refuses what Python's {@code json.loads} refuses and Gson's non-lenient reader accepts, and
	 * nesting deeper than {@link #MAX_DEPTH}. Everything else about the structure is Gson's to
	 * check.
	 */
	private static void checkSyntax(String json) throws IOException {
		if (!json.isEmpty() && json.charAt(0) == '\uFEFF') {
			throw notJson("the text starts with a byte order mark");
		}
		int depth = 0;
		int i = 0;
		int n = json.length();
		while (i < n) {
			char c = json.charAt(i);
			if (c == '"') {
				i = endOfString(json, i + 1);
			}
			else if (c == '[' || c == '{') {
				if (++depth > MAX_DEPTH) {
					throw notJson("values are nested deeper than " + MAX_DEPTH + " levels");
				}
				i++;
			}
			else if (c == ']' || c == '}') {
				depth--;
				i++;
			}
			else if (isAsciiLetter(c)) {
				int end = i;
				while (end < n && isAsciiLetter(json.charAt(end))) {
					end++;
				}
				String word = json.substring(i, end);
				if (!WORDS.contains(word)) {
					throw notJson("unexpected literal '" + shorten(word) + "' at offset " + i);
				}
				i = end;
			}
			else if (STRUCTURE.indexOf(c) >= 0) {
				i++;
			}
			else {
				throw notJson("unexpected character " + describe(c) + " at offset " + i);
			}
		}
	}

	/** The index after the string that starts before {@code i}, or the end of an open string. */
	private static int endOfString(String json, int i) throws IOException {
		int n = json.length();
		while (i < n) {
			char c = json.charAt(i);
			if (c == '"') {
				return i + 1;
			}
			if (c < 0x20) {
				throw notJson("control character " + codePoint(c) + " in a string at offset " + i);
			}
			if (c != '\\') {
				i++;
				continue;
			}
			if (i + 1 >= n) {
				return n;
			}
			char escape = json.charAt(i + 1);
			if (escape == 'u') {
				String hex = json.substring(i + 2, Math.min(i + 6, n));
				if (!HEX4.matcher(hex).matches()) {
					throw notJson("invalid escape '\\u" + visible(hex) + "' at offset " + i);
				}
				i += 6;
			}
			else if ("\"\\/bfnrt".indexOf(escape) >= 0) {
				i += 2;
			}
			else {
				throw notJson("invalid escape '\\" + visible(String.valueOf(escape)) +
					"' at offset " + i);
			}
		}
		return n;
	}

	private static float[] vector(JsonElement element, int index, int dimension)
			throws IOException {
		JsonArray values = array(element, "fingerprint vector " + index);
		if (values.size() != dimension) {
			throw refused("fingerprint vector " + index + " has length " + values.size() +
				", model dimension is " + dimension);
		}
		float[] vector = new float[dimension];
		for (int j = 0; j < dimension; j++) {
			JsonElement value = values.get(j);
			double number = isNumber(value) ? value.getAsDouble() : Double.NaN;
			// The values are float32 written as decimals; one that is finite as a double but not
			// as a float could never be a written float32 value.
			if (!Double.isFinite(number) || !Float.isFinite((float) number)) {
				throw refused("fingerprint vector " + index +
					" must hold only finite numbers (no NaN, infinity or null), value " + j +
					" is " + quote(value));
			}
			vector[j] = (float) number;
		}
		return vector;
	}

	private static int positiveInt(JsonElement element, String what) throws IOException {
		if (isNumber(element)) {
			String text = element.getAsString();
			// Integer.MAX_VALUE has 10 digits; a longer integer can never fit.
			if (text.length() <= 11 && INTEGER.matcher(text).matches()) {
				long value = Long.parseLong(text);
				if (value > 0 && value <= Integer.MAX_VALUE) {
					return (int) value;
				}
			}
		}
		throw refused(
			what + " must be an integer above 0 that fits an int, got " + quote(element));
	}

	private static String nonEmptyString(JsonElement element, String what) throws IOException {
		if (element.isJsonPrimitive() && element.getAsJsonPrimitive().isString() &&
			!element.getAsString().isEmpty()) {
			return element.getAsString();
		}
		throw refused(what + " must be a non-empty string, got " + quote(element));
	}

	private static boolean isNumber(JsonElement element) {
		return element.isJsonPrimitive() && element.getAsJsonPrimitive().isNumber();
	}

	private static JsonElement require(JsonObject object, String key, String where)
			throws IOException {
		JsonElement element = object.get(key);
		if (element == null) {
			throw refused(where + " is missing '" + key + "'");
		}
		return element;
	}

	private static JsonObject object(JsonElement element, String what) throws IOException {
		if (!element.isJsonObject()) {
			throw refused(what + " must be a JSON object");
		}
		return element.getAsJsonObject();
	}

	private static JsonArray array(JsonElement element, String what) throws IOException {
		if (!element.isJsonArray()) {
			throw refused(what + " must be a list");
		}
		return element.getAsJsonArray();
	}

	private static float[][] copy(float[][] vectors) {
		float[][] copy = new float[vectors.length][];
		for (int i = 0; i < vectors.length; i++) {
			copy[i] = vectors[i] == null ? null : vectors[i].clone();
		}
		return copy;
	}

	private static boolean isAsciiLetter(char c) {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
	}

	/** A value as JSON, cut to {@link #QUOTED} characters. */
	private static String quote(JsonElement element) {
		return shorten(element.toString());
	}

	private static String shorten(String text) {
		return text.length() <= QUOTED ? text : text.substring(0, QUOTED) + "...";
	}

	/** A printable ASCII character in quotes, anything else as its code point. */
	private static String describe(char c) {
		return c > 0x20 && c < 0x7F ? "'" + c + "'" : codePoint(c);
	}

	/** {@code text} with every character outside printable ASCII written as its code point. */
	private static String visible(String text) {
		StringBuilder out = new StringBuilder();
		for (char c : text.toCharArray()) {
			out.append(c >= 0x20 && c < 0x7F ? String.valueOf(c) : codePoint(c));
		}
		return out.toString();
	}

	private static String codePoint(char c) {
		return String.format("U+%04X", (int) c);
	}

	/** Gson's syntax messages add a second line pointing at its troubleshooting page. */
	private static String firstLine(Exception e) {
		String message = String.valueOf(e.getMessage());
		int end = message.indexOf('\n');
		return end < 0 ? message : message.substring(0, end);
	}

	private static IOException notJson(String reason) {
		return new IOException("Fingerprint manifest is not valid JSON: " + reason);
	}

	private static IOException refused(String reason) {
		return new IOException("Fingerprint manifest refused: " + reason);
	}
}
