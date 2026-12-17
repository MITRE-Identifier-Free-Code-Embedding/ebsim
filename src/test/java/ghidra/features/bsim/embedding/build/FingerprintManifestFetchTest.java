package ghidra.features.bsim.embedding.build;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import org.gradle.testkit.runner.BuildResult;
import org.gradle.testkit.runner.GradleRunner;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Runs {@code gradle/fingerprint-manifest.gradle} in a small synthetic Gradle project (no Ghidra,
 * no network): the pin check, the offline copy, the skip when the output already has the pinned
 * hash, the download failure hint, and what the zip packs. The manifest bytes are synthetic.
 */
class FingerprintManifestFetchTest {

	private static final String PACKED = "BSimEmbedding/data/fingerprint/manifest.json";

	private static final byte[] SYNTHETIC =
		"{\"synthetic\": \"not a real manifest\"}\n".getBytes(StandardCharsets.UTF_8);

	@TempDir
	Path project;

	@TempDir
	Path outside;

	private Path copy;

	@BeforeEach
	void writeProject() throws IOException {
		String script = System.getProperty("ebsim.fingerprintFetchScript");
		// Gradle's test task sets it; an IDE run without it skips these tests instead of failing.
		Assumptions.assumeTrue(script != null && Files.isRegularFile(Path.of(script)),
			"run through ./gradlew test, which sets ebsim.fingerprintFetchScript");
		Files.writeString(project.resolve("settings.gradle"),
			"rootProject.name = 'BSimEmbedding'\n");
		// buildExtension stands in for Ghidra's: the whole project folder under the module name,
		// and a duplicate path silently keeps the first file, as support/buildExtension.gradle does.
		Files.writeString(project.resolve("build.gradle"), """
			tasks.register('buildExtension', Zip) {
				duplicatesStrategy = 'exclude'
				archiveFileName = 'extension.zip'
				destinationDirectory = layout.buildDirectory.dir('dist')
				from(projectDir) {
					exclude 'build/**', '.gradle/**', '*.gradle', 'gradle/**'
					into 'BSimEmbedding'
				}
			}
			apply from: '%s'
			""".formatted(script.replace("\\", "/").replace("'", "\\'")));
		copy = Files.write(outside.resolve("manifest.json"), SYNTHETIC);
	}

	@Test
	void wrongPinFailsWithTheMismatchMessageAndLeavesNothing() throws IOException {
		String pin = sha256("something else".getBytes(StandardCharsets.UTF_8));
		writePin("https://example.invalid/manifest.json", pin);

		BuildResult result = runner("fetchFingerprintManifest", localCopy()).buildAndFail();

		assertTrue(result.getOutput()
				.contains("Fingerprint manifest SHA-256 " + sha256(SYNTHETIC) +
					" does not match the pin " + pin),
			result.getOutput());
		assertEquals(List.of(), fetchedFiles());
	}

	@Test
	void matchingCopyIsPackedOnce() throws IOException {
		writePin("https://example.invalid/manifest.json", sha256(SYNTHETIC));
		Files.writeString(project.resolve("README.md"), "kept\n");

		runner("buildExtension", localCopy()).build();

		assertEquals(List.of("manifest.json"), fetchedFiles());
		assertArrayEquals(SYNTHETIC,
			Files.readAllBytes(project.resolve("build/fingerprint/manifest.json")));
		Map<String, byte[]> zip = readZip(project.resolve("build/dist/extension.zip"));
		List<String> manifests =
			zip.keySet().stream().filter(name -> name.endsWith("manifest.json")).toList();
		assertEquals(List.of(PACKED), manifests);
		assertArrayEquals(SYNTHETIC, zip.get(PACKED));
		assertTrue(zip.containsKey("BSimEmbedding/README.md"), zip.keySet().toString());
	}

	@Test
	void strayManifestFailsTheBuildAndIsNamed() throws IOException {
		writePin("https://example.invalid/manifest.json", sha256(SYNTHETIC));
		byte[] stray = "stray".getBytes(StandardCharsets.UTF_8);
		Files.write(project.resolve("manifest.json"), stray);
		Files.createDirectories(project.resolve("docs"));
		Files.write(project.resolve("docs/manifest.json"), stray);
		// A stray copy where the build packs the fetched one would shadow it in the zip.
		Files.createDirectories(project.resolve("data/fingerprint"));
		Files.write(project.resolve("data/fingerprint/manifest.json"), stray);

		BuildResult result = runner("buildExtension", localCopy()).buildAndFail();

		assertTrue(result.getOutput().contains("Stray manifest.json would be packed into the " +
			"extension zip: data/fingerprint/manifest.json, docs/manifest.json, manifest.json."),
			result.getOutput());
		assertFalse(Files.exists(project.resolve("build/dist/extension.zip")));
	}

	@Test
	void outputWithThePinnedHashIsKeptWithoutFetching() throws IOException {
		writePin("https://example.invalid/manifest.json", sha256(SYNTHETIC));
		runner("fetchFingerprintManifest", localCopy()).build();

		// A changed input reruns the task; the output already has the pinned hash, so the
		// missing copy (and the unreachable URL) is never touched.
		runner("fetchFingerprintManifest",
			"-PfingerprintManifestFile=" + outside.resolve("gone.json")).build();

		assertEquals(List.of("manifest.json"), fetchedFiles());
		assertArrayEquals(SYNTHETIC,
			Files.readAllBytes(project.resolve("build/fingerprint/manifest.json")));
	}

	@Test
	void downloadFailureNamesTheTruststoreAndTheOfflineCopy() throws IOException {
		// Port 1 on the loopback refuses the connection at once.
		writePin("https://127.0.0.1:1/manifest.json", sha256(SYNTHETIC));

		BuildResult result = runner("fetchFingerprintManifest").buildAndFail();

		String output = result.getOutput();
		assertTrue(output.contains(
			"Cannot download the fingerprint manifest from https://127.0.0.1:1/manifest.json"),
			output);
		assertTrue(output.contains("-Djavax.net.ssl.trustStore="), output);
		assertTrue(output.contains("-PfingerprintManifestFile="), output);
		assertEquals(List.of(), fetchedFiles());
	}

	@Test
	void invalidPinFileIsRefused() throws IOException {
		writePin("http://example.invalid/manifest.json", sha256(SYNTHETIC));

		BuildResult result = runner("fetchFingerprintManifest", localCopy()).buildAndFail();

		assertTrue(result.getOutput().contains("must set url= (https) and sha256="),
			result.getOutput());
	}

	private String localCopy() {
		return "-PfingerprintManifestFile=" + copy;
	}

	private GradleRunner runner(String... arguments) {
		List<String> args = new ArrayList<>(List.of(arguments));
		args.add("--offline");
		args.add("--stacktrace");
		GradleRunner runner = GradleRunner.create().withProjectDir(project.toFile())
				.withArguments(args);
		String testKitDir = System.getProperty("ebsim.testKitDir");
		if (testKitDir != null) {
			runner.withTestKitDir(Path.of(testKitDir).toFile());
		}
		return runner;
	}

	private void writePin(String url, String sha256) throws IOException {
		Path gradle = Files.createDirectories(project.resolve("gradle"));
		Files.writeString(gradle.resolve("fingerprint-manifest.properties"),
			"url=" + url + "\nsha256=" + sha256 + "\n");
	}

	/** The names in build/fingerprint, sorted; a left-over .part file would show here. */
	private List<String> fetchedFiles() throws IOException {
		Path dir = project.resolve("build/fingerprint");
		if (!Files.isDirectory(dir)) {
			return List.of();
		}
		try (Stream<Path> files = Files.list(dir)) {
			return files.map(path -> path.getFileName().toString()).sorted().toList();
		}
	}

	private static Map<String, byte[]> readZip(Path zip) throws IOException {
		Map<String, byte[]> entries = new TreeMap<>();
		try (ZipFile file = new ZipFile(zip.toFile())) {
			for (ZipEntry entry : Collections.list(file.entries())) {
				if (!entry.isDirectory()) {
					entries.put(entry.getName(), file.getInputStream(entry).readAllBytes());
				}
			}
		}
		return entries;
	}

	private static String sha256(byte[] bytes) {
		try {
			return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}
}
