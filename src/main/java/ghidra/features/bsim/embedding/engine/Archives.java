package ghidra.features.bsim.embedding.engine;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.StandardOpenOption.CREATE_NEW;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharacterCodingException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.*;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

import org.apache.commons.compress.archivers.zip.ZipFile;

/** Validates complete archive sets before writing any extracted files. */
public final class Archives {
	private static final Charset CP437 = Charset.forName("IBM437");
	private static final Pattern COMPONENT = Pattern.compile("[A-Za-z0-9._+-]+");
	private static final Pattern DEVICE = Pattern.compile(
		"CON|PRN|AUX|NUL|CONIN\\$|CONOUT\\$|COM[0-9]|LPT[0-9]", Pattern.CASE_INSENSITIVE);
	private static final int EXPANSION_LIMIT = 20;
	private static final long MEMBER_BYTES_LIMIT = 8L * 1024 * 1024 * 1024;
	private static final int ENTRY_COUNT_LIMIT = 100_000;

	private Archives() {}

	record Source(Path path, String format, long compressedSize) {
		Source(Path path, String format) throws IOException {
			this(path, format, Files.size(path));
		}
	}

	enum Kind { FILE, FOLDER, SYMLINK, HARDLINK }

	record Member(String name, Kind kind, String target, int mode, long size) {
		String baseName() {
			return name.substring(name.lastIndexOf('/') + 1);
		}

		String parent() {
			return Archives.parent(name);
		}

		boolean isLink() {
			return kind == Kind.SYMLINK || kind == Kind.HARDLINK;
		}
	}

	private record Entry(Source source, Member member, String digest) {}

	private record Node(String path, boolean folder, Entry entry) {}

	@FunctionalInterface
	interface Reader {
		void read(Member member, InputStream payload) throws IOException;
	}

	public static void extract(Path archive, String format, Path target) throws IOException {
		validate(List.of(new Source(archive, format)), () -> false).extract(target, () -> false);
	}

	static Layout validate(List<Source> sources, BooleanSupplier cancelled) throws IOException {
		List<List<Entry>> layers = new ArrayList<>();
		Map<String, Entry> all = new LinkedHashMap<>();
		Map<String, Node> paths = new HashMap<>();
		Budget budget = new Budget(sources);
		for (Source source : sources) {
			List<Entry> layer = new ArrayList<>();
			Map<String, Entry> byName = new LinkedHashMap<>();
			read(source, budget, cancelled, (member, payload) -> {
				String digest = member.kind == Kind.FILE
						? FileDigest.copy(payload, member.size, OutputStream.nullOutputStream(), cancelled)
						: "";
				Entry entry = new Entry(source, member, digest);
				Entry previous = byName.put(member.name, entry);
				if (previous != null && (member.isLink() || previous.member.isLink())) {
					throw refuse(source, member.name, "is listed twice, once as a link");
				}
				if (member.kind == Kind.HARDLINK &&
					(!validPath(member.target) || !parent(member.target).equals(member.parent()) ||
					 !regularFile(byName.get(member.target)))) {
					throw refuse(source, member.name, "hardlink must name an earlier sibling file");
				}
				layer.add(entry);
			});
			for (Entry entry : layer) {
				Member member = entry.member;
				if (member.kind == Kind.SYMLINK) {
					validateSymlink(entry, byName);
				}
				validatePath(entry, paths);
			}
			for (Entry entry : byName.values()) {
				Entry previous = all.putIfAbsent(entry.member.name, entry);
				if (previous != null && !sameContents(previous, entry)) {
					throw conflict(entry, previous, "has different contents at the same path");
				}
			}
			layers.add(layer);
		}
		return new Layout(List.copyOf(sources), layers, all);
	}

	private static boolean regularFile(Entry entry) {
		return entry != null && entry.member.kind == Kind.FILE;
	}

	private static void validateSymlink(Entry entry, Map<String, Entry> byName) throws IOException {
		Member member = entry.member;
		Set<String> seen = new HashSet<>();
		seen.add(member.name);
		String folder = member.parent();
		String step = member.target;
		while (validComponent(step)) {
			String sibling = folder.isEmpty() ? step : folder + "/" + step;
			Entry next = byName.get(sibling);
			if (regularFile(next)) {
				return;
			}
			if (next == null || next.member.kind != Kind.SYMLINK || !seen.add(sibling)) {
				break;
			}
			step = next.member.target;
		}
		throw refuse(entry.source, member.name, "symlink must resolve to a sibling file");
	}

	private static void validatePath(Entry entry, Map<String, Node> paths) throws IOException {
		String name = entry.member.name;
		for (String prefix = name; !prefix.isEmpty(); prefix = parent(prefix)) {
			boolean folder = !prefix.equals(name) || entry.member.kind == Kind.FOLDER;
			Node previous = paths.putIfAbsent(prefix.toLowerCase(Locale.ROOT),
				new Node(prefix, folder, entry));
			if (previous != null && !previous.path.equals(prefix)) {
				throw conflict(entry, previous.entry, "differs only by case");
			}
			if (previous != null && previous.folder != folder) {
				throw conflict(entry, previous.entry, "uses the same path as both a file or link and a folder");
			}
		}
	}

	private static boolean sameContents(Entry first, Entry second) {
		return first.member.kind == second.member.kind && first.digest.equals(second.digest) &&
			(!first.member.isLink() || first.member.target.equals(second.member.target));
	}

	private static String parent(String name) {
		int slash = name.lastIndexOf('/');
		return slash < 0 ? "" : name.substring(0, slash);
	}

	static boolean validComponent(String component) {
		int dot = component.indexOf('.');
		String stem = dot < 0 ? component : component.substring(0, dot);
		return COMPONENT.matcher(component).matches() && !component.endsWith(".") &&
			!DEVICE.matcher(stem).matches();
	}

	static boolean validPath(String name) {
		return Arrays.stream(name.split("/", -1)).allMatch(Archives::validComponent);
	}

	static Member member(Source source, String stored, Kind kind, String target, int mode,
			long size) throws IOException {
		String name = stored;
		if (kind == Kind.FOLDER && name.endsWith("/")) {
			name = name.substring(0, name.length() - 1);
		}
		if (!validPath(name)) {
			throw refuse(source, stored, "has a nonportable path");
		}
		if (size < 0) {
			throw refuse(source, stored, "has a negative size");
		}
		return new Member(name, kind, target, mode, size);
	}

	private static void read(Source source, Budget budget, BooleanSupplier cancelled, Reader reader)
			throws IOException {
		try {
			switch (source.format) {
				case "zip" -> readZip(source, budget, cancelled, reader);
				case "tar.gz" -> TarMembers.read(source, budget, cancelled, reader);
				default -> throw refuse(source, "", "has unsupported archive format " + source.format);
			}
		}
		catch (ArchiveException e) {
			throw e;
		}
		catch (IOException | IllegalArgumentException e) {
			throw new IOException(source.path.getFileName() + ": " + Objects.toString(e.getMessage(), e.getClass().getSimpleName()), e);
		}
	}

	private static void readZip(Source source, Budget budget, BooleanSupplier cancelled, Reader reader)
			throws IOException {
		try (ZipFile zip = ZipFile.builder().setPath(source.path).setCharset(CP437)
				.setUseUnicodeExtraFields(false).get()) {
			int index = 0;
			for (var entries = zip.getEntries(); entries.hasMoreElements();) {
				Downloader.checkCancelled(cancelled);
				var entry = entries.nextElement();
				index++;
				budget.count(source, "#" + index);
				String name;
				try {
					Charset encoding = entry.getGeneralPurposeBit().usesUTF8ForNames() ? UTF_8 : CP437;
					name = decode(entry.getRawName(), encoding);
				}
				catch (CharacterCodingException e) {
					throw refuse(source, "#" + index, "has an invalid UTF-8 name");
				}
				if (!name.equals(entry.getName())) {
					throw refuse(source, name, "has a stored name that differs from its decoded path");
				}
				if (entry.isUnixSymlink()) {
					throw refuse(source, name, "is a zip symlink");
				}
				Kind kind = entry.isDirectory() ? Kind.FOLDER : Kind.FILE;
				Member member = member(source, name, kind, "", -1, entry.getSize());
				budget.reserve(source, name, member.size);
				if (kind == Kind.FOLDER && member.size != 0) {
					throw refuse(source, name, "is a zip folder with a payload");
				}
				try (InputStream payload = zip.getInputStream(entry)) {
					reader.read(member, payload);
					if (payload.read() != -1) {
						throw refuse(source, name, "is larger than its declared size");
					}
				}
			}
		}
	}

	private static String decode(byte[] bytes, Charset encoding) throws CharacterCodingException {
		return encoding.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
	}

	/** Counts declared bytes before reading them. Each file stream is limited to that reservation. */
	static final class Budget {
		private long remainingBytes;
		private int remainingMembers = ENTRY_COUNT_LIMIT;

		Budget(List<Source> sources) {
			for (Source source : sources) {
				long available = Long.MAX_VALUE - remainingBytes;
				remainingBytes += source.compressedSize > available / EXPANSION_LIMIT
						? available : source.compressedSize * EXPANSION_LIMIT;
			}
		}

		void count(Source source, String name) throws IOException {
			if (remainingMembers-- == 0) {
				throw refuse(source, name, "exceeds the archive set member limit");
			}
		}

		void reserve(Source source, String name, long size) throws IOException {
			if (size > MEMBER_BYTES_LIMIT || size > remainingBytes) {
				throw refuse(source, name, "exceeds the unpacked size limit");
			}
			remainingBytes -= size;
		}
	}

	static IOException refuse(Source source, String name, String why) {
		String display = name.replace("\0", "\\0").replace("\n", "\\n").replace("\r", "\\r");
		return new ArchiveException(source.path.getFileName() + ": member '" + display + "' " + why);
	}

	private static IOException conflict(Entry entry, Entry other, String why) {
		return refuse(entry.source, entry.member.name, why + " with member '" + other.member.name +
			"' in " + other.source.path.getFileName());
	}

	private static final class ArchiveException extends IOException {
		ArchiveException(String message) {
			super(message);
		}
	}

	static final class Layout {
		private final List<Source> sources;
		private final List<List<Entry>> layers;
		private final String stripped;

		Layout(List<Source> sources, List<List<Entry>> layers, Map<String, Entry> contents) {
			this.sources = sources;
			this.layers = layers;
			this.stripped = commonFolder(contents);
		}

		private static String commonFolder(Map<String, Entry> contents) {
			for (String name : contents.keySet()) {
				int slash = name.indexOf('/');
				if (slash >= 0) {
					String folder = name.substring(0, slash);
					if (contents.values().stream().allMatch(entry ->
						entry.member.name.startsWith(folder + "/") ||
						(entry.member.name.equals(folder) && entry.member.kind == Kind.FOLDER))) {
						return folder + "/";
					}
					break;
				}
			}
			return "";
		}

		List<String> executablePaths(String executable) {
			return layers.getFirst().stream()
				.map(Entry::member)
				.filter(member -> member.kind != Kind.FOLDER &&
					member.baseName().equals(executable))
				.map(member -> unpacked(member.name))
				.distinct()
				.toList();
		}

		List<String> partFolders() {
			Set<String> folders = new LinkedHashSet<>();
			for (List<Entry> part : layers.subList(1, layers.size())) {
				for (Entry entry : part) {
					if (entry.member.kind != Kind.FOLDER) {
						String name = entry.member.name;
						int slash = name.indexOf('/');
						folders.add(slash < 0 || !stripped.isEmpty() ? "" : name.substring(0, slash));
					}
				}
			}
			return List.copyOf(folders);
		}

		void extract(Path target, BooleanSupplier cancelled) throws IOException {
			Files.createDirectory(target);
			try {
				write(target, cancelled);
			}
			catch (IOException | RuntimeException e) {
				try {
					EngineFiles.deleteTree(target);
				}
				catch (IOException cleanup) {
					e.addSuppressed(cleanup);
				}
				throw e;
			}
		}

		private void write(Path target, BooleanSupplier cancelled) throws IOException {
			Budget budget = new Budget(sources);
			Set<String> written = new HashSet<>();
			Map<Path, Integer> folderModes = new LinkedHashMap<>();
			for (int layer = 0; layer < sources.size(); layer++) {
				Source source = sources.get(layer);
				List<Entry> entries = layers.get(layer);
				Map<String, Entry> effective = new HashMap<>();
				entries.forEach(entry -> effective.put(entry.member.name, entry));
				Iterator<Entry> expected = entries.iterator();
				List<Member> hardlinks = new ArrayList<>();
				read(source, budget, cancelled, (member, payload) -> {
					if (!expected.hasNext()) {
						throw refuse(source, member.name, "was added after validation");
					}
					Entry entry = expected.next();
					if (!entry.member.equals(member)) {
						throw refuse(source, member.name, "changed after validation");
					}
					boolean write = entry == effective.get(member.name) && written.add(member.name);
					Path dest = target.resolve(unpacked(member.name));
					if (member.kind == Kind.FILE) {
						if (write) {
							Files.createDirectories(dest.getParent());
						}
						try (OutputStream out = write ? Files.newOutputStream(dest, CREATE_NEW, WRITE)
								: OutputStream.nullOutputStream()) {
							if (!entry.digest.equals(FileDigest.copy(payload, member.size, out, cancelled))) {
								throw refuse(source, member.name, "changed after validation");
							}
						}
						if (write) {
							setMode(dest, member.mode);
						}
					}
					else if (write) {
						switch (member.kind) {
							case FOLDER -> {
								Files.createDirectories(dest);
								if (!dest.equals(target) && member.mode >= 0) {
									folderModes.put(dest, member.mode | 0700);
								}
							}
							case SYMLINK -> {
								Files.createDirectories(dest.getParent());
								Files.createSymbolicLink(dest, dest.getFileSystem().getPath(member.target));
							}
							case HARDLINK -> hardlinks.add(member);
							default -> throw new AssertionError(member.kind);
						}
					}
				});
				if (expected.hasNext()) {
					throw refuse(source, expected.next().member.name, "disappeared after validation");
				}
				for (Member link : hardlinks) {
					Files.createLink(target.resolve(unpacked(link.name)),
						target.resolve(unpacked(link.target)));
				}
			}
			for (Path path : folderModes.keySet().stream()
					.sorted(Comparator.comparingInt(Path::getNameCount).reversed()).toList()) {
				setMode(path, folderModes.get(path));
			}
		}

		private String unpacked(String name) {
			if (!stripped.isEmpty() && name.equals(stripped.substring(0, stripped.length() - 1))) {
				return "";
			}
			return name.substring(stripped.length());
		}
	}

	private static void setMode(Path path, int mode) throws IOException {
		if (mode < 0 || Files.getFileAttributeView(path, PosixFileAttributeView.class) == null) {
			return;
		}
		Set<PosixFilePermission> permissions = EnumSet.noneOf(PosixFilePermission.class);
		PosixFilePermission[] values = PosixFilePermission.values();
		for (int i = 0; i < values.length; i++) {
			if ((mode & (0400 >> i)) != 0) {
				permissions.add(values[i]);
			}
		}
		Files.setPosixFilePermissions(path, permissions);
	}
}
