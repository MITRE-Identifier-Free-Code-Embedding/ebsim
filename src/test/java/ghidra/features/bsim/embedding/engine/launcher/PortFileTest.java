package ghidra.features.bsim.embedding.engine.launcher;

import static java.nio.file.attribute.PosixFilePermissions.fromString;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PortFileTest {
	private static final PortFile.Record RECORD = new PortFile.Record(12345, "test-only-key",
		"model.gguf", "a".repeat(64), "macos-arm64-cpu", "MTL0: Apple Silicon = GPU",
		1_750_000_000_000L, 15, "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa");
	@TempDir Path dir;

	@Test
	void readLiveIsForClientsOutsideTheLauncherJvm() throws Exception {
		Path file = dir.resolve(PortFile.FILE_NAME);
		try (AliveLock held = AliveLock.hold(dir)) {
			var local = new PortFile.Record(RECORD.port(), RECORD.key(), RECORD.modelFile(),
				RECORD.modelSha256(), RECORD.build(), RECORD.device(), RECORD.startedAtMillis(),
				RECORD.idleMinutes(), held.launcherToken());
			PortFile.write(file, local);
			assertTrue(AliveLock.launcherAlive(dir));
			assertEquals(local, PortFile.read(file).orElseThrow());
			assertTrue(PortFile.readLive(file).isEmpty());
		}
	}

	@Test
	void portFileRoundTrips() throws Exception {
		Path file = dir.resolve(PortFile.FILE_NAME);
		PortFile.write(file, RECORD);
		assertEquals(RECORD, PortFile.read(file).orElseThrow());
		PortFile.write(file, new PortFile.Record(23456, RECORD.key(), RECORD.modelFile(),
			RECORD.modelSha256(), RECORD.build(), RECORD.device(), RECORD.startedAtMillis(), 0,
			RECORD.launcherToken()));
		assertEquals(23456, PortFile.read(file).orElseThrow().port());
		PortFile.delete(file);
		PortFile.delete(file);
		assertTrue(PortFile.read(file).isEmpty());
	}

	@Test
	void portFileToStringHidesTheKey() {
		assertFalse(RECORD.toString().contains(RECORD.key()));
		assertFalse(RECORD.toString().contains(RECORD.launcherToken()));
		assertTrue(RECORD.toString().contains("12345"));
	}

	@Test
	void validatesPortRecordAgainstSelectedArtifacts() {
		assertTrue(RECORD.matchesArtifacts("model.gguf", "a".repeat(64), "macos-arm64-cpu"));
		assertFalse(RECORD.matchesArtifacts("other.gguf", "a".repeat(64), "macos-arm64-cpu"));
		assertFalse(RECORD.matchesArtifacts("model.gguf", "b".repeat(64), "macos-arm64-cpu"));
		assertFalse(RECORD.matchesArtifacts("model.gguf", "a".repeat(64), "macos-x64-cpu"));
	}

	@Test
	void portFilePublicationLeavesNoTemporaryFiles() throws Exception {
		Path file = dir.resolve(PortFile.FILE_NAME);
		PortFile.write(file, RECORD);
		PortFile.write(file, RECORD);
		try (var children = Files.list(dir)) {
			assertEquals(List.of(file), children.toList());
		}
	}

	@Test
	void oversizedAndInvalidUtf8FilesReadAsEmpty() throws Exception {
		Path file = dir.resolve(PortFile.FILE_NAME);
		PortFile.write(file, RECORD);
		Files.writeString(file, "#" + "x".repeat(16 * 1024),
			java.nio.file.StandardOpenOption.APPEND);
		assertTrue(PortFile.read(file).isEmpty());
		PortFile.write(file, RECORD);
		Files.write(file, new byte[] {'#', (byte) 0xff}, java.nio.file.StandardOpenOption.APPEND);
		assertTrue(PortFile.read(file).isEmpty());
	}

	@Test
	void malformedPortFileReadsAsEmpty() throws Exception {
		Path file = dir.resolve(PortFile.FILE_NAME);
		assertTrue(PortFile.read(file).isEmpty());
		for (String bad : List.of("port=abc", "port=0", "port=65536", "key=", "modelFile=../file",
				"modelSha256=abc", "build=", "device=", "startedAtMillis=-1", "idleMinutes=-1",
				"launcherToken=invalid")) {
			PortFile.write(file, RECORD);
			String property = bad.substring(0, bad.indexOf('='));
			String valid = Files.readString(file);
			assertTrue(valid.contains(property + "="));
			Files.writeString(file, valid.replaceFirst("(?m)^" + property + "=.*$", bad));
			assertTrue(PortFile.read(file).isEmpty(), property);
		}
		Files.writeString(file, "key=\\" + "uXYZZ");
		assertTrue(PortFile.read(file).isEmpty());
		assertTrue(PortFile.read(dir).isEmpty());
	}

	@Test
	void portFileIsOwnerOnlyOnPosix() throws Exception {
		assumeTrue(Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null);
		Path file = dir.resolve(PortFile.FILE_NAME);
		PortFile.write(file, RECORD);
		assertEquals(fromString("rw-------"), Files.getPosixFilePermissions(file));
	}

	@Test
	void portFileIsOwnerOnlyOnWindows() throws Exception {
		assumeTrue(Files.getFileAttributeView(dir, AclFileAttributeView.class) != null &&
			Files.getFileAttributeView(dir, PosixFileAttributeView.class) == null);
		Path file = dir.resolve(PortFile.FILE_NAME);
		PortFile.write(file, RECORD);
		assertOwnerOnlyAcl(file);
	}

	@Test
	void runDirIsPrivate() throws Exception {
		Path run = dir.resolve("run/config");
		OwnerOnlyFiles.createPrivateDirectories(run);
		OwnerOnlyFiles.createPrivateDirectories(run);
		if (Files.getFileAttributeView(run, PosixFileAttributeView.class) != null) {
			assertEquals(fromString("rwx------"), Files.getPosixFilePermissions(run));
			assertEquals(fromString("rwx------"), Files.getPosixFilePermissions(run.getParent()));
		}
		else {
			assertOwnerOnlyAcl(run);
			assertOwnerOnlyAcl(run.getParent());
		}
	}

	private static void assertOwnerOnlyAcl(Path path) throws Exception {
		var view = Files.getFileAttributeView(path, AclFileAttributeView.class);
		assertEquals(List.of(view.getOwner()), view.getAcl().stream()
			.map(AclEntry::principal).distinct().toList());
	}
}
