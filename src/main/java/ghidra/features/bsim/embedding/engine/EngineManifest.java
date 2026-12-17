package ghidra.features.bsim.embedding.engine;

import java.io.IOException;
import java.math.BigInteger;
import java.util.*;
import java.util.regex.Pattern;

import com.google.gson.*;

import ghidra.features.bsim.embedding.engine.ManifestFile.Kind;
import ghidra.features.bsim.embedding.identity.FingerprintManifest;

/** The file inventory of the manifest shipped with EBSim. */
public record EngineManifest(int schemaVersion, String modelId, String llamaCppTag,
		String defaultModelFile, List<ManifestFile> files) {

	private static final Pattern POSITIVE_INTEGER = Pattern.compile("[1-9][0-9]*");
	private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
	private static final Pattern FILE_NAME = Pattern.compile("[A-Za-z0-9._+-]+");
	private static final int FILE_NAME_DISPLAY_LIMIT = 80;
	private static final Pattern DEVICE_NAME = Pattern.compile(
		"(?:CON|PRN|AUX|NUL|(?:COM|LPT)[0-9])(?:\\..*)?", Pattern.CASE_INSENSITIVE);
	private static EngineManifest shipped;

	public EngineManifest {
		files = List.copyOf(files);
	}

	/** Reads the shipped manifest or development override and caches the first successful load. */
	public static synchronized EngineManifest shipped() throws IOException {
		if (shipped == null) {
			shipped = parseShipped(FingerprintManifest.readShippedText());
		}
		return shipped;
	}

	/** Validates both the engine inventory and the shipped fingerprint from the same text. */
	public static EngineManifest parseShipped(String text) throws IOException {
		EngineManifest engine = parse(text);
		FingerprintManifest.parseShipped(text);
		return engine;
	}

	static synchronized void resetShippedForTests() {
		shipped = null;
	}

	public Optional<ManifestFile> server(String os, String arch, String variant) {
		ServerKey key = new ServerKey(os, arch, variant);
		return files.stream()
			.filter(file -> file.kind() == Kind.SERVER && key.equals(ServerKey.of(file)))
			.findFirst();
	}

	/**
	 * Resolves a server entry's extra archives in their listed order.
	 * @throws IOException if a named server part is absent from this manifest
	 */
	public List<ManifestFile> partsOf(ManifestFile server) throws IOException {
		List<ManifestFile> parts = new ArrayList<>();
		for (String name : server.parts()) {
			parts.add(files.stream()
				.filter(file -> file.kind() == Kind.SERVER_PART && file.name().equals(name))
				.findFirst()
				.orElseThrow(() -> refused("unknown server part '" + name + "'")));
		}
		return List.copyOf(parts);
	}

	public Optional<ManifestFile> modelFile(String quant) {
		return files.stream()
			.filter(file -> file.kind() == Kind.MODEL && file.quant().equals(quant))
			.findFirst();
	}

	/** Validates the JSON manifest against the model-artifacts toolkit's consumer contract. */
	public static EngineManifest parse(String json) throws IOException {
		JsonObject root = FingerprintManifest.parseJsonObject(json);
		JsonElement version = require(root, "schema_version");
		int schema = schemaVersion(version);
		JsonObject model = object(require(root, "model"), "model");
		String modelId = string(require(model, "id"), "model id");
		String tag = string(require(root, "llama_cpp_tag"), "llama_cpp_tag");
		String defaultFile = string(require(root, "default_model_file"), "default_model_file");
		string(require(root, "gguf_version"), "gguf_version");
		string(require(model, "pooling"), "model pooling");
		JsonElement normalize = require(model, "normalize");
		if (!normalize.isJsonPrimitive() || !normalize.getAsJsonPrimitive().isBoolean()) {
			throw refused("model normalize must be a boolean");
		}
		positiveInteger(require(model, "context_length"), "model context_length");
		BigInteger dimension = positiveInteger(require(model, "dimension"), "model dimension");
		validateFingerprint(object(require(root, "fingerprint"), "fingerprint"), dimension);

		Map<String, ManifestFile> byName = new LinkedHashMap<>();
		Set<ServerKey> servers = new HashSet<>();
		for (JsonElement entry : array(require(root, "files"), "files")) {
			ManifestFile file = parseFile(object(entry, "file entry"), schema);
			if (byName.putIfAbsent(file.name(), file) != null) {
				throw refused("duplicate file name '" + file.name() + "'");
			}
			if (file.kind() == Kind.SERVER && !servers.add(ServerKey.of(file))) {
				throw refused("two servers for " + file.os() + "/" + file.arch() +
					" (" + file.variant() + ")");
			}
		}
		validateParts(byName);

		ManifestFile defaultModel = byName.get(defaultFile);
		if (defaultModel == null || defaultModel.kind() != Kind.MODEL) {
			throw refused("default_model_file must name a listed model file");
		}
		return new EngineManifest(schema, modelId, tag, defaultFile,
			new ArrayList<>(byName.values()));
	}

	private static int schemaVersion(JsonElement value) throws IOException {
		return switch (isNumber(value) ? value.getAsString() : "") {
			case "1" -> 1;
			case "2" -> 2;
			default -> throw refused("unsupported schema_version, expected integer 1 or 2");
		};
	}

	private static ManifestFile parseFile(JsonObject entry, int schema) throws IOException {
		String name = string(require(entry, "name"), "file name");
		if (!FILE_NAME.matcher(name).matches() || name.endsWith(".") ||
			DEVICE_NAME.matcher(name).matches()) {
			throw refused("file name must be a single portable path component: " +
				escapeFileName(name));
		}
		String where = "file '" + name + "'";
		Kind kind = switch (string(require(entry, "kind"), where + " kind")) {
			case "model" -> Kind.MODEL;
			case "server" -> Kind.SERVER;
			case "server-part" -> Kind.SERVER_PART;
			default -> throw refused(where + " has an unknown kind");
		};
		if (schema == 1 && kind == Kind.SERVER_PART) {
			throw refused("schema 1 cannot list " + where + " as a server-part");
		}

		String format = string(require(entry, "format"), where + " format");
		String quant = nullableString(require(entry, "quant"), where + " quant");
		String os = nullableString(entry.get("os"), where + " os");
		String arch = nullableString(entry.get("arch"), where + " arch");
		String variant = nullableString(entry.get("variant"), where + " variant");
		if (kind == Kind.MODEL && (quant == null || os != null || arch != null || variant != null)) {
			throw refused(where + " needs a quant and null platform fields");
		}
		if (kind != Kind.MODEL && (quant != null || os == null || arch == null || variant == null)) {
			throw refused(where + " needs os, arch, variant and a null quant");
		}

		long size;
		try {
			size = positiveInteger(require(entry, "size"), where + " size").longValueExact();
		}
		catch (ArithmeticException e) {
			throw refused(where + " size exceeds the largest supported file size");
		}
		String sha = string(require(entry, "sha256"), where + " sha256");
		if (!SHA256.matcher(sha).matches()) {
			throw refused(where + " sha256 must be 64 lowercase hexadecimal characters");
		}

		List<String> parts = new ArrayList<>();
		if (entry.has("parts")) {
			if (schema != 2 || kind != Kind.SERVER) {
				throw refused("only a schema 2 server can have a parts key, found on " + where);
			}
			JsonArray names = array(entry.get("parts"), where + " parts");
			if (names.isEmpty()) {
				throw refused(where + " parts must list at least one file");
			}
			for (JsonElement part : names) {
				parts.add(string(part, where + " part name"));
			}
		}
		return new ManifestFile(name, kind, format, quant, size, sha, os, arch, variant, parts);
	}

	private static String escapeFileName(String name) {
		StringBuilder escaped = new StringBuilder(FILE_NAME_DISPLAY_LIMIT).append('"');
		for (int i = 0; i < name.length(); i++) {
			char ch = name.charAt(i);
			String piece = switch (ch) {
				case '"', '\\' -> "\\" + ch;
				default -> ch >= ' ' && ch <= '~' ? String.valueOf(ch) :
					String.format("\\u%04x", (int) ch);
			};
			int suffixLength = i == name.length() - 1 ? 1 : 4;
			if (escaped.length() + piece.length() + suffixLength > FILE_NAME_DISPLAY_LIMIT) {
				return escaped.append("...\"").toString();
			}
			escaped.append(piece);
		}
		return escaped.append('"').toString();
	}

	private static void validateParts(Map<String, ManifestFile> byName) throws IOException {
		Set<String> referencedParts = new HashSet<>();
		for (ManifestFile server : byName.values()) {
			for (String name : server.parts()) {
				ManifestFile part = byName.get(name);
				if (part == null || part.kind() != Kind.SERVER_PART) {
					throw refused("server '" + server.name() + "' lists '" + name +
						"', which must be a listed server-part file");
				}
				if (!referencedParts.add(name)) {
					throw refused("server-part '" + name + "' is listed more than once");
				}
				if (!ServerKey.of(part).equals(ServerKey.of(server))) {
					throw refused("server-part '" + name + "' must share its server '" +
						server.name() + "' platform");
				}
			}
		}
		for (ManifestFile file : byName.values()) {
			if (file.kind() == Kind.SERVER_PART && !referencedParts.contains(file.name())) {
				throw refused("no server lists server-part '" + file.name() + "'");
			}
		}
	}

	private static void validateFingerprint(JsonObject fingerprint, BigInteger dimension)
			throws IOException {
		JsonArray probes = array(require(fingerprint, "probes"), "fingerprint probes");
		JsonArray vectors = array(require(fingerprint, "vectors"), "fingerprint vectors");
		if (probes.isEmpty() || probes.size() != vectors.size()) {
			throw refused("fingerprint needs at least one probe and one vector per probe");
		}
		for (int i = 0; i < probes.size(); i++) {
			string(probes.get(i), "fingerprint probe " + i);
			JsonArray vector = array(vectors.get(i), "fingerprint vector " + i);
			if (!BigInteger.valueOf(vector.size()).equals(dimension)) {
				throw refused("fingerprint vector " + i + " must match the model dimension");
			}
			for (JsonElement number : vector) {
				if (!isNumber(number) || !Double.isFinite(number.getAsDouble())) {
					throw refused("fingerprint vector " + i + " must hold only finite numbers");
				}
			}
		}
		JsonElement threshold = require(fingerprint, "threshold");
		double value = isNumber(threshold) ? threshold.getAsDouble() : Double.NaN;
		if (!(value > 0.0 && value <= 1.0)) {
			throw refused("fingerprint threshold must be a number in (0, 1]");
		}
	}

	private static JsonElement require(JsonObject object, String key) throws IOException {
		JsonElement value = object.get(key);
		if (value == null) {
			throw refused("missing '" + key + "'");
		}
		return value;
	}

	private static JsonObject object(JsonElement value, String where) throws IOException {
		if (!value.isJsonObject()) {
			throw refused(where + " must be a JSON object");
		}
		return value.getAsJsonObject();
	}

	private static JsonArray array(JsonElement value, String where) throws IOException {
		if (!value.isJsonArray()) {
			throw refused(where + " must be a list");
		}
		return value.getAsJsonArray();
	}

	private static String string(JsonElement value, String where) throws IOException {
		if (value.isJsonPrimitive() && value.getAsJsonPrimitive().isString() &&
			!value.getAsString().isEmpty()) {
			return value.getAsString();
		}
		throw refused(where + " must be a non-empty string");
	}

	private static String nullableString(JsonElement value, String where) throws IOException {
		return value == null || value.isJsonNull() ? null : string(value, where);
	}

	private static BigInteger positiveInteger(JsonElement value, String where) throws IOException {
		if (isNumber(value) && POSITIVE_INTEGER.matcher(value.getAsString()).matches()) {
			return new BigInteger(value.getAsString());
		}
		throw refused(where + " must be an integer above zero");
	}

	private static boolean isNumber(JsonElement value) {
		return value.isJsonPrimitive() && value.getAsJsonPrimitive().isNumber();
	}

	private static IOException refused(String message) {
		return new IOException("Engine manifest refused: " + message);
	}

	private record ServerKey(String os, String arch, String variant) {
		static ServerKey of(ManifestFile file) {
			return new ServerKey(file.os(), file.arch(), file.variant());
		}
	}
}
