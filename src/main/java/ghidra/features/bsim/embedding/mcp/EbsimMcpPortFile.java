package ghidra.features.bsim.embedding.mcp;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * Runtime discovery contract for the embedded EBSim MCP server: a small JSON
 * file that advertises the running server's endpoint so external clients can
 * find it without a fixed port.
 */
public final class EbsimMcpPortFile {
	private static final Gson GSON =
		new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();

	public record Endpoint(int schemaVersion, String host, int port, String transport,
			String url, String sseUrl, long pid, String startedAt, String ebsimVersion) {
	}

	private EbsimMcpPortFile() {
	}

	public static void write(Path file, Endpoint ep) {
		try {
			Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
			Files.writeString(tmp, toJson(ep));
			trySetOwnerOnly(tmp);
			Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE,
				StandardCopyOption.REPLACE_EXISTING);
		}
		catch (IOException e) {
			throw new UncheckedIOException(e);
		}
	}

	public static Optional<Endpoint> read(Path file) {
		try {
			if (file == null || !Files.isRegularFile(file)) {
				return Optional.empty();
			}
			return Optional.of(fromJson(Files.readString(file)));
		}
		catch (IOException | RuntimeException e) {
			// Missing/unreadable/malformed file: discovery simply fails, never throws.
			return Optional.empty();
		}
	}

	// Serialize and parse the Endpoint through Gson's version-stable JsonObject API
	// rather than automatic record binding (GSON.toJson(record)/fromJson(str, Endpoint.class)).
	// Ghidra 12.0 bundles gson 2.9.0, which predates Java-record support (added in gson 2.10)
	// and throws IllegalAccessException when reflecting into a record's components. The
	// JsonObject API works on every gson version Ghidra bundles across supported releases.

	private static String toJson(Endpoint ep) {
		JsonObject o = new JsonObject();
		o.addProperty("schemaVersion", ep.schemaVersion());
		o.addProperty("host", ep.host());
		o.addProperty("port", ep.port());
		o.addProperty("transport", ep.transport());
		o.addProperty("url", ep.url());
		o.addProperty("sseUrl", ep.sseUrl());
		o.addProperty("pid", ep.pid());
		o.addProperty("startedAt", ep.startedAt());
		o.addProperty("ebsimVersion", ep.ebsimVersion());
		return GSON.toJson(o);
	}

	private static Endpoint fromJson(String content) {
		JsonObject o = JsonParser.parseString(content).getAsJsonObject();
		return new Endpoint(
			o.get("schemaVersion").getAsInt(),
			o.get("host").getAsString(),
			o.get("port").getAsInt(),
			o.get("transport").getAsString(),
			o.get("url").getAsString(),
			o.get("sseUrl").getAsString(),
			o.get("pid").getAsLong(),
			o.get("startedAt").getAsString(),
			o.get("ebsimVersion").getAsString());
	}

	public static void delete(Path file) {
		try {
			Files.deleteIfExists(file);
		}
		catch (IOException ignored) {
			// best-effort cleanup
		}
	}

	public static boolean isStale(Endpoint ep) {
		return ProcessHandle.of(ep.pid()).map(handle -> !handle.isAlive()).orElse(true);
	}

	private static void trySetOwnerOnly(Path path) {
		try {
			Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
		}
		catch (UnsupportedOperationException | IOException ignored) {
			// non-POSIX filesystem (e.g. Windows); best effort only
		}
	}
}
