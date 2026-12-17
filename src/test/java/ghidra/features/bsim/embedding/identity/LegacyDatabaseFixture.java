package ghidra.features.bsim.embedding.identity;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Writes small databases in the format EBSim 1.3.x leaves on disk: {@code embedding-bsim.properties}
 * without any {@code identity.*} or {@code legacy.*} field, and a {@code functions.tsv} whose rows
 * are encoded here (base64url without padding, as the store writes them), so the fixture does not
 * depend on the store's own writer.
 */
public final class LegacyDatabaseFixture {

	static final String SERVER_ADDRESS = "http://127.0.0.1:1";
	static final String MODEL_ID = "bsim-code-embed";
	static final int DIMENSION = 8;

	private static final String HEADER = "# Embedding BSim function records v1";
	private static final String MD5 = "0123456789abcdef0123456789abcdef";

	private LegacyDatabaseFixture() {
	}

	/**
	 * A 1.3.x database with a header comment and three v3 rows whose bodies are already trimmed.
	 *
	 * @param dir the database folder, created if missing
	 * @return {@code dir}
	 */
	public static Path clean(Path dir) throws IOException {
		writeProperties(dir);
		List<String> lines = new ArrayList<>();
		lines.add(HEADER);
		lines.add(v3Row("alpha", 0x1000, "int alpha(void) {\n  return 1;\n}"));
		lines.add(v3Row("beta", 0x2000, "int beta(int x) {\n  return x + 1;\n}"));
		lines.add(v3Row("gamma", 0x3000, "void gamma(void) {}"));
		writeFunctions(dir, lines);
		return dir;
	}

	/**
	 * A 1.3.x database with a header comment, one blank line, one v1 row whose stored body starts
	 * with {@code \n} (as written before v1.2.1), one v2 and two v3 rows with trimmed bodies, one v3
	 * row whose body ends in U+00A0, one v3 row whose body is U+3000 alone and one v3 row with a
	 * broken vector. The store accepts 6 rows, 3 of which differ from what EBSim now sends.
	 *
	 * @param dir the database folder, created if missing
	 * @return {@code dir}
	 */
	public static Path withDiffering(Path dir) throws IOException {
		writeProperties(dir);
		List<String> lines = new ArrayList<>();
		lines.add(HEADER);
		lines.add("");
		lines.add(v1Row("old_style", 0x1000, "\nint old_style(void) {}"));
		lines.add(v2Row("second", 0x2000, "int second(void) {}"));
		lines.add(v3Row("third", 0x3000, "int third(void) {}"));
		lines.add(v3Row("fourth", 0x4000, "int fourth(void) {}"));
		lines.add(v3Row("nbsp_tail", 0x5000, "int nbsp_tail(void) {}\u00A0"));
		lines.add(v3Row("ideographic", 0x6000, "\u3000"));
		String broken = v3Row("broken", 0x7000, "int broken(void) {}");
		lines.add(broken.substring(0, broken.lastIndexOf(',')));
		writeFunctions(dir, lines);
		return dir;
	}

	/**
	 * Appends one line to the database's {@code functions.tsv}.
	 *
	 * @param dir the database folder
	 * @param row the line, without a line break
	 */
	static void appendRow(Path dir, String row) throws IOException {
		Files.writeString(dir.resolve("functions.tsv"), row + "\n", StandardCharsets.UTF_8,
			StandardOpenOption.APPEND);
	}

	/** A v3 row (22 fields) for a Ghidra pseudo-C function. */
	static String v3Row(String functionName, long address, String body) {
		String stableId = MD5 + ":" + Long.toUnsignedString(address) + ":" + functionName;
		return String.join("\t", "v3", encode(stableId), "GHIDRA_PSEUDO_C", MD5,
			encode("legacy.bin"), encode("x86:LE:64:default"), encode("gcc"), encode(functionName),
			Long.toHexString(address), encode(body), encode("pseudo-c"), encode(body), "", "", "",
			"", "0", "0", "0", "0", "0", vector(body));
	}

	/** A v2 row (21 fields) for a Ghidra pseudo-C function. */
	static String v2Row(String functionName, long address, String body) {
		String stableId = MD5 + ":" + Long.toUnsignedString(address) + ":" + functionName;
		return String.join("\t", "v2", encode(stableId), "GHIDRA_PSEUDO_C", MD5,
			encode("legacy.bin"), encode("x86:LE:64:default"), encode("gcc"), encode(functionName),
			Long.toHexString(address), encode(body), encode("pseudo-c"), encode(body), "", "", "",
			"", "0", "0", "0", "0", vector(body));
	}

	/** A v1 row (9 fields). */
	static String v1Row(String functionName, long address, String body) {
		return String.join("\t", "v1", MD5, encode("legacy.bin"), encode("x86:LE:64:default"),
			encode("gcc"), encode(functionName), Long.toHexString(address), encode(body),
			vector(body));
	}

	private static void writeProperties(Path dir) throws IOException {
		Files.createDirectories(dir);
		Files.writeString(dir.resolve("embedding-bsim.properties"),
			"#Embedding BSim database\n" + "version=1\n" + "serverAddress=http\\://127.0.0.1\\:1\n" +
				"modelId=" + MODEL_ID + "\n" + "dimension=" + DIMENSION + "\n",
			StandardCharsets.UTF_8);
	}

	private static void writeFunctions(Path dir, List<String> lines) throws IOException {
		Files.writeString(dir.resolve("functions.tsv"), String.join("\n", lines) + "\n",
			StandardCharsets.UTF_8);
	}

	private static String encode(String text) {
		return Base64.getUrlEncoder()
				.withoutPadding()
				.encodeToString(text.getBytes(StandardCharsets.UTF_8));
	}

	/** A deterministic vector derived from the body's hash code. */
	private static String vector(String body) {
		int seed = body.hashCode();
		StringBuilder text = new StringBuilder();
		for (int i = 0; i < DIMENSION; i++) {
			if (i != 0) {
				text.append(',');
			}
			seed = seed * 1103515245 + 12345;
			text.append(Float.toString(((seed >>> 8) & 0xFFFF) / 65535.0f - 0.5f));
		}
		return text.toString();
	}
}
