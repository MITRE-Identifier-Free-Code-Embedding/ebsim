package ghidra.features.bsim.embedding.engine;

import static ghidra.features.bsim.embedding.engine.Archives.*;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.zip.GZIPInputStream;

import org.apache.commons.compress.archivers.tar.TarUtils;

/** Reads stored tar headers without normalizing names or following links. */
final class TarMembers {
	private static final int TAR_BLOCK = 512;
	private static final byte[] ZERO_BLOCK = new byte[TAR_BLOCK];
	private static final int MAX_METADATA = 64 * 1024;
	private static final int MAX_PADDING = 64 * 1024;

	private TarMembers() {}

	static void read(Source source, Budget budget, BooleanSupplier cancelled, Reader reader)
			throws IOException {
		try (InputStream input = new GZIPInputStream(Files.newInputStream(source.path()))) {
			Map<String, String> global = new HashMap<>();
			Map<String, String> local = new HashMap<>();
			String longName = null;
			byte[] longLink = null;
			int index = 0;
			while (true) {
				Downloader.checkCancelled(cancelled);
				byte[] header = input.readNBytes(TAR_BLOCK);
				if (header.length == 0) {
					break;
				}
				if (Arrays.equals(header, ZERO_BLOCK)) {
					// Consume any tar padding so the gzip stream validates its trailer.
					if (input.readNBytes(MAX_PADDING + 1).length > MAX_PADDING) {
						throw refuse(source, "", "has excessive trailing tar padding");
					}
					break;
				}
				index++;
				String where = "#" + index;
				budget.count(source, where);
				if (header.length != TAR_BLOCK || !TarUtils.verifyCheckSum(header)) {
					throw refuse(source, where, "has an unreadable tar header");
				}
				byte type = header[156];
				long size = TarUtils.parseOctalOrBinary(header, 124, 12);
				if (size < 0) {
					throw refuse(source, where, "has a negative size");
				}
				switch (type) {
					case 'L', 'K', 'x', 'g', 'X' -> {
						budget.reserve(source, where, size);
						byte[] data = readMetadata(source, where, input, size);
						if (type == 'L') {
							longName = storedText(source, where, data, 0, data.length);
						}
						else if (type == 'K') {
							longLink = data;
						}
						else {
							parsePax(source, where, data, type == 'g' ? global : local);
						}
					}
					default -> {
						Map<String, String> pax = new HashMap<>(global);
						pax.putAll(local);
						String name = pax.get("path");
						if (name == null) {
							name = longName == null ? headerName(source, where, header) : longName;
						}
						Kind kind = switch (type) {
							case 0, '0' -> Kind.FILE;
							case '5' -> Kind.FOLDER;
							case '2' -> Kind.SYMLINK;
							case '1' -> Kind.HARDLINK;
							default -> throw refuse(source, name, "is a special tar member");
						};
						if (kind != Kind.FILE && size != 0) {
							throw refuse(source, name, "is a non-regular tar member with a payload");
						}
						String target = "";
						if (kind == Kind.SYMLINK || kind == Kind.HARDLINK) {
							target = pax.get("linkpath");
							if (target == null) {
								target = longLink == null
										? storedText(source, name, header, 157, 100)
										: storedText(source, name, longLink, 0, longLink.length);
							}
						}
						if (pax.keySet().stream().anyMatch(key ->
							key.startsWith("GNU.sparse.") || key.equals("SCHILY.realsize"))) {
							throw refuse(source, name, "is a sparse tar member");
						}
						if (pax.containsKey("size")) {
							size = Long.parseLong(pax.get("size"));
						}
						if (kind != Kind.FILE && size != 0) {
							throw refuse(source, name, "is a non-regular tar member with a payload");
						}
						int mode = (int) TarUtils.parseOctalOrBinary(header, 100, 8);
						Member member = member(source, name, kind, target, mode, size);
						budget.reserve(source, name, member.size());
						reader.read(member, input);
						local.clear();
						longName = null;
						longLink = null;
					}
				}
				input.skipNBytes((TAR_BLOCK - size % TAR_BLOCK) % TAR_BLOCK);
			}
		}
	}

	private static String headerName(Source source, String where, byte[] header) throws IOException {
		String name = storedText(source, where, header, 0, 100);
		// The GNU header reuses the ustar prefix bytes for timestamps and sparse data.
		if (header[257] == 'u' && header[258] == 's' && header[259] == 't' &&
			header[260] == 'a' && header[261] == 'r' && header[262] == 0) {
			String prefix = storedText(source, name, header, 345, 155);
			if (!prefix.isEmpty()) {
				name = prefix + "/" + name;
			}
		}
		return name;
	}

	private static byte[] readMetadata(Source source, String where, InputStream input, long size)
			throws IOException {
		if (size > MAX_METADATA) {
			throw refuse(source, where, "has an oversized tar extension record");
		}
		byte[] data = input.readNBytes((int) size);
		if (data.length != size) {
			throw refuse(source, where, "has a truncated tar extension record");
		}
		return data;
	}

	private static void parsePax(Source source, String where, byte[] data, Map<String, String> pax)
			throws IOException {
		int start = 0;
		while (start < data.length) {
			int space = start;
			while (space < data.length && data[space] >= '0' && data[space] <= '9') {
				space++;
			}
			if (space == start || space == data.length || data[space] != ' ') {
				throw refuse(source, where, "has an invalid pax record length");
			}
			int length = Integer.parseInt(new String(data, start, space - start, UTF_8));
			if (length <= space - start + 2 || length > data.length - start ||
				data[start + length - 1] != '\n') {
				throw refuse(source, where, "has a truncated pax record");
			}
			int end = start + length;
			String record = decodeTar(source, where, data, space + 1, end - space - 2);
			int equals = record.indexOf('=');
			if (equals <= 0) {
				throw refuse(source, where, "has an invalid pax record");
			}
			String key = record.substring(0, equals);
			String value = record.substring(equals + 1);
			switch (key) {
				case "path", "linkpath", "size", "SCHILY.realsize" -> pax.put(key, value);
				default -> {
					if (key.startsWith("GNU.sparse.")) {
						pax.put("GNU.sparse.", value);
					}
				}
			}
			start = end;
		}
	}

	private static String storedText(Source source, String where, byte[] bytes, int start, int size)
			throws IOException {
		int trimmed = size;
		while (trimmed > 0 && bytes[start + trimmed - 1] == 0) {
			trimmed--;
		}
		return decodeTar(source, where, bytes, start, trimmed);
	}

	private static String decodeTar(Source source, String where, byte[] bytes, int start, int size)
			throws IOException {
		try {
			String text = UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes, start, size)).toString();
			if (text.indexOf(0) >= 0) {
				throw refuse(source, where, "has an embedded NUL in its tar metadata");
			}
			return text;
		}
		catch (CharacterCodingException e) {
			throw refuse(source, where, "has invalid UTF-8 tar metadata");
		}
	}
}
