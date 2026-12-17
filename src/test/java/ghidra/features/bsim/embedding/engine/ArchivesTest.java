package ghidra.features.bsim.embedding.engine;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.archivers.tar.TarConstants;
import org.apache.commons.compress.archivers.tar.TarUtils;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream;
import org.apache.commons.compress.archivers.zip.UnixStat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ArchivesTest {
	@TempDir Path tmp;

	@Test
	void refusesOverCapTarAndZipBeforeCreatingOutput() throws IOException {
		String repeated = "a".repeat(256 * 1024);
		for (Path archive : List.of(tar("large.tar.gz", List.of(file("large", repeated))),
				zip("large.zip", Map.of("large", repeated)))) {
			String format = archive.toString().endsWith(".zip") ? "zip" : "tar.gz";
			Path target = tmp.resolve("unpacked");
			IOException error = assertThrows(IOException.class, () ->
				Archives.extract(archive, format, target));
			assertTrue(error.getMessage().contains("unpacked size"), error::getMessage);
			assertFalse(Files.exists(target));
		}
	}

	@Test
	void theArchiveSetSharesOneUnpackedSizeBudget() throws IOException {
		String repeated = "a".repeat(24 * 1024);
		Path server = zip("server.zip", Map.of("server", repeated));
		Path part = zip("part.zip", Map.of("part", repeated));
		List<Archives.Source> sources = List.of(new Archives.Source(server, "zip", 900),
			new Archives.Source(part, "zip", 900));
		IOException error = assertThrows(IOException.class, () ->
			Archives.validate(sources, () -> false));
		assertTrue(error.getMessage().contains("part.zip"), error::getMessage);
		assertTrue(error.getMessage().contains("unpacked size limit"), error::getMessage);
	}

	@Test
	void refusesOversizedTarMetadataFromItsHeader() throws IOException {
		Path archive = tar("metadata.tar.gz", List.of(file("entry", "content")));
		rewriteFirstTarHeader(archive, raw -> {
			raw[156] = 'x';
			TarUtils.formatLongOctalBytes(64 * 1024 + 1, raw, 124, 12);
		});
		IOException error = assertThrows(IOException.class, () ->
			Archives.validate(List.of(new Archives.Source(archive, "tar.gz", 256 * 1024)),
				() -> false));
		assertTrue(error.getMessage().contains("oversized tar extension record"), error::getMessage);
	}

	@Test
	void rejectsCaseCollisionInsideOneArchive() throws IOException {
		assertRefused(zip("collision.zip", Map.of("top/File", "a", "top/file", "b")),
			"zip", "differs only by case");
	}

	@Test
	void refusesCrossFolderHardlinkAndPathLikeSymlink() throws IOException {
		assertRefused(tar("hardlink.tar.gz", List.of(file("a/real", "file"),
			link("b/hard", "a/real", TarConstants.LF_LINK))), "tar.gz", "earlier sibling");
		assertRefused(tar("symlink.tar.gz", List.of(file("a/real", "file"),
			link("a/soft", "a/real", TarConstants.LF_SYMLINK))), "tar.gz", "a/soft");
	}

	@Test
	void checksTarTypeAndIgnoresTheLinkFieldOfRegularFiles() throws IOException {
		assertRefused(tar("contiguous.tar.gz", List.of(link("file", "", (byte) '7'))),
			"tar.gz", "special tar member");
		Path archive = tar("regular.tar.gz", List.of(file("file", "content")));
		rewriteFirstTarHeader(archive, raw -> raw[157] = (byte) 0xff);
		Path target = tmp.resolve("unpacked");
		Archives.extract(archive, "tar.gz", target);
		assertEquals("content", Files.readString(target.resolve("file")));
	}

	@Test
	void extractedFoldersKeepOwnerAccessForCleanup() throws IOException {
		assumeTrue(Files.getFileStore(tmp).supportsFileAttributeView("posix"));
		TarArchiveEntry folder = new TarArchiveEntry("bin/");
		folder.setMode(0500);
		Path archive = tar("folders.tar.gz", List.of(
			new Member(folder, new byte[0]), file("bin/tool", "bytes"), file("other", "bytes")));
		Path target = tmp.resolve("unpacked");
		Archives.extract(archive, "tar.gz", target);
		assertTrue(Files.isWritable(target.resolve("bin")));
	}

	@Test
	void tarEntryEscapingTargetIsRefused() throws IOException {
		Path archive = tar("bad.tar.gz", List.of(file("../escape", "bad")));
		assertRefused(archive, "tar.gz", "../escape");
	}

	@Test
	void zipEntryEscapingTargetIsRefused() throws IOException {
		Path archive = zip("bad.zip", Map.of("../escape", "bad"));
		assertRefused(archive, "zip", "../escape");
	}

	@Test
	void linkPointingOutsideIsRefused() throws IOException {
		Path archive = tar("bad.tar.gz", List.of(
			link("folder/library.so", "../elsewhere", TarConstants.LF_SYMLINK)));
		assertRefused(archive, "tar.gz", "folder/library.so");
	}

	@Test
	void singleTopFolderIsFlattened() throws IOException {
		Path archive = tar("server.tar.gz",
			List.of(file("one/llama-server", "server"), file("one/bin/other", "tool")));
		Path target = tmp.resolve("unpacked");
		Archives.extract(archive, "tar.gz", target);
		assertEquals("server", Files.readString(target.resolve("llama-server")));
		assertEquals("tool", Files.readString(target.resolve("bin/other")));
		assertFalse(Files.exists(target.resolve("one")));
	}

	@Test
	void executableBitIsKeptOnPosix() throws IOException {
		assumeTrue(Files.getFileStore(tmp).supportsFileAttributeView("posix"));
		Path archive = tar("server.tar.gz", List.of(file("tool", "utility")));
		Path target = tmp.resolve("unpacked");
		Archives.extract(archive, "tar.gz", target);
		assertTrue(Files.isExecutable(target.resolve("tool")));
	}

	@Test
	void siblingLinksAreRecreatedAsLinks() throws IOException {
		assumeTrue(Files.getFileStore(tmp).supportsFileAttributeView("posix"));
		Path archive = tar("server.tar.gz", List.of(
			link("top/lib.so", "lib.so.1", TarConstants.LF_SYMLINK),
			link("top/lib.so.1", "lib.so.1.0", TarConstants.LF_SYMLINK),
			file("top/lib.so.1.0", "library"),
			link("top/hard.so", "top/lib.so.1.0", TarConstants.LF_LINK)));
		Path target = tmp.resolve("unpacked");
		Archives.extract(archive, "tar.gz", target);
		assertEquals(Path.of("lib.so.1"), Files.readSymbolicLink(target.resolve("lib.so")));
		assertEquals("library", Files.readString(target.resolve("lib.so")));
		assertTrue(Files.isSameFile(target.resolve("hard.so"), target.resolve("lib.so.1.0")));
	}

	@Test
	void refusesCrossArchiveCaseAndFileConflictsBeforeWriting() throws IOException {
		Path server = zip("server.zip", Map.of("top/a", "first"));
		for (String partPath : List.of("TOP/b", "top/a/b", "top/a")) {
			Path part = zip("part.zip", Map.of(partPath, "second"));
			IOException error = assertThrows(IOException.class, () -> Archives.validate(
				List.of(new Archives.Source(server, "zip"), new Archives.Source(part, "zip")),
				() -> false));
			assertTrue(error.getMessage().contains("server.zip"), error::getMessage);
			assertTrue(error.getMessage().contains("part.zip"), error::getMessage);
			assertTrue(error.getMessage().contains(partPath), error::getMessage);
		}
		Path same = zip("same.zip", Map.of("top/a", "first"));
		assertDoesNotThrow(() -> Archives.validate(
			List.of(new Archives.Source(server, "zip"), new Archives.Source(same, "zip")),
			() -> false));
	}

	@Test
	void rejectsNonportableStoredZipNames() throws IOException {
		for (String name : List.of("bin//x", "bin\\x", "bin/aux.dll", "bin/space name",
			"bin/name.", "bin/a\0b", "bin/é")) {
			assertRefused(zip("bad.zip", Map.of(name, "bad")), "zip", name);
		}
	}

	@Test
	void symlinksCannotCrossArchivesOrCycleAndHardlinksRequireAnEarlierSibling()
			throws IOException {
		Path linkOnly = tar("link.tar.gz", List.of(
			link("one/lib.so", "real.so", TarConstants.LF_SYMLINK)));
		Path targetOnly = tar("target.tar.gz", List.of(file("one/real.so", "library")));
		assertThrows(IOException.class, () -> Archives.validate(
			List.of(new Archives.Source(linkOnly, "tar.gz"),
				new Archives.Source(targetOnly, "tar.gz")), () -> false));
		assertRefused(tar("cycle.tar.gz", List.of(
			link("one/a", "b", TarConstants.LF_SYMLINK),
			link("one/b", "a", TarConstants.LF_SYMLINK))), "tar.gz", "one/a");
		assertRefused(tar("late.tar.gz", List.of(
			link("one/a", "one/b", TarConstants.LF_LINK),
			file("one/b", "later"))), "tar.gz", "one/a");
	}

	@Test
	void rejectsTarFoldersAndLinksWithPayloads() throws IOException {
		for (byte type : new byte[] {TarConstants.LF_DIR, TarConstants.LF_LINK, TarConstants.LF_SYMLINK}) {
			Path archive = tar("payload.tar.gz", List.of(file("member", "bytes")));
			rewriteFirstTarHeader(archive, raw -> {
				raw[156] = type;
				raw[157] = 'x';
			});
			assertRefused(archive, "tar.gz", "non-regular tar member with a payload");
		}
	}

	@Test
	void tarChecksRawNameAndStoredType() throws IOException {
		for (byte[] name : List.of(new byte[] {'a', 0, 'b'}, new byte[] {'a', (byte) 0xff},
			new byte[] {'a', '/'})) {
			Path archive = tar("raw.tar.gz", List.of(file("a", "file")));
			rewriteFirstTarHeader(archive, raw -> {
				Arrays.fill(raw, 0, 100, (byte) 0);
				System.arraycopy(name, 0, raw, 0, name.length);
			});
			IOException error = assertThrows(IOException.class, () ->
				Archives.extract(archive, "tar.gz", tmp.resolve("unpacked")));
			assertTrue(error.getMessage().contains("raw.tar.gz"), error::getMessage);
			assertFalse(Files.exists(tmp.resolve("unpacked")));
		}
	}

	@Test
	void paxLongNameControlsTheExtractedPath() throws IOException {
		String name = "top/" + "d".repeat(110) + "/library.dll";
		Path archive = tar("pax.tar.gz", List.of(file(name, "bytes")));
		Path target = tmp.resolve("unpacked");
		Archives.extract(archive, "tar.gz", target);
		assertEquals("bytes", Files.readString(target.resolve(name.substring(4))));
	}

	@Test
	void zipSymlinksAreRefused() throws IOException {
		Path archive = tmp.resolve("link.zip");
		try (var out = new ZipArchiveOutputStream(archive.toFile())) {
			var entry = new ZipArchiveEntry("link");
			entry.setUnixMode(UnixStat.LINK_FLAG | 0777);
			out.putArchiveEntry(entry);
			out.write("target".getBytes(UTF_8));
			out.closeArchiveEntry();
		}
		assertRefused(archive, "zip", "link");
	}

	@Test
	void flattenedPartRecordsTheCommonFolderAsTheInstallRoot() throws IOException {
		Path archive = zip("server.zip", Map.of("one/llama-server", "server"));
		Path part = zip("part.zip", Map.of("one/lib/cuda.so", "library"));
		Archives.Layout layout = Archives.validate(List.of(
			new Archives.Source(archive, "zip"), new Archives.Source(part, "zip")), () -> false);
		assertEquals(List.of(""), layout.partFolders());
	}

	private void assertRefused(Path archive, String format, String name) {
		Path target = tmp.resolve("unpacked");
		IOException error = assertThrows(IOException.class,
			() -> Archives.extract(archive, format, target));
		assertTrue(error.getMessage().contains(archive.getFileName().toString()), error::getMessage);
		if (!name.contains("\0")) {
			assertTrue(error.getMessage().contains(name), error::getMessage);
		}
		assertFalse(Files.exists(target));
	}

	private Path zip(String name, Map<String, String> files) throws IOException {
		return Files.write(tmp.resolve(name), EngineFilesTest.zip(files));
	}

	private Path tar(String name, List<Member> entries) throws IOException {
		Path path = tmp.resolve(name);
		try (var out = new TarArchiveOutputStream(new GZIPOutputStream(Files.newOutputStream(path)))) {
			out.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX);
			for (Member member : entries) {
				out.putArchiveEntry(member.entry());
				out.write(member.payload());
				out.closeArchiveEntry();
			}
		}
		return path;
	}

	private static Member file(String name, String contents) {
		byte[] payload = contents.getBytes(UTF_8);
		TarArchiveEntry entry = new TarArchiveEntry(name, true);
		entry.setMode(0755);
		entry.setSize(payload.length);
		return new Member(entry, payload);
	}

	private static Member link(String name, String target, byte type) {
		TarArchiveEntry entry = new TarArchiveEntry(name, type, true);
		entry.setLinkName(target);
		return new Member(entry, new byte[0]);
	}

	private static void rewriteFirstTarHeader(Path archive, Consumer<byte[]> edit)
			throws IOException {
		byte[] raw;
		try (var in = new GZIPInputStream(Files.newInputStream(archive))) {
			raw = in.readAllBytes();
		}
		edit.accept(raw);
		Arrays.fill(raw, 148, 156, (byte) ' ');
		TarUtils.formatCheckSumOctalBytes(TarUtils.computeCheckSum(Arrays.copyOf(raw, 512)),
			raw, 148, 8);
		try (var out = new GZIPOutputStream(Files.newOutputStream(archive))) {
			out.write(raw);
		}
	}

	private record Member(TarArchiveEntry entry, byte[] payload) {}
}
