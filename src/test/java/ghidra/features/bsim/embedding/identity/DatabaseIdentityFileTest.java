package ghidra.features.bsim.embedding.identity;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.io.Reader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.store.DatabaseWriteLock;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

class DatabaseIdentityFileTest {

	private static final LocalDate ON = LocalDate.of(2026, 11, 25);
	private static final String PUBLISHED_ID = "BUSTA-IFCE-Qwen3-0.6B";

	@Test
	void publishedRoundTrips(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.clean(dir);
		DatabaseIdentityFile.write(dir,
			DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, 0.995, ON));

		DatabaseIdentity read = DatabaseIdentityFile.read(dir);

		assertEquals(DatabaseIdentity.Kind.PUBLISHED, read.kind());
		assertEquals(PUBLISHED_ID, read.modelId());
		assertEquals(InputRule.DEFAULT, read.inputRule());
		assertEquals(0.995, read.threshold());
		assertEquals(ON, read.verifiedOn());
		assertEquals(EbsimVersion.current(), read.verifiedBy());
		assertNull(read.customVectors());
		assertNull(read.scan());
		assertNull(read.problem());
		assertEquals("2", properties(dir).getProperty("version"));
		assertEquals("published", properties(dir).getProperty("identity.kind"));
		assertEquals("trim-v1, max 32767 tokens", properties(dir).getProperty("identity.inputRule"));
	}

	@Test
	void customRoundTripsVectorsBitExact(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.clean(dir);
		editProperties(dir, p -> p.setProperty("dimension", "1024"));
		float[][] vectors = new float[16][1024];
		Random random = new Random(17);
		for (float[] vector : vectors) {
			for (int i = 0; i < vector.length; i++) {
				vector[i] = (float) random.nextGaussian();
			}
		}
		vectors[3][5] = -0.0f;
		vectors[7][9] = Float.MIN_VALUE;
		DatabaseIdentityFile.write(dir,
			DatabaseIdentity.custom(vectors, InputRule.DEFAULT, 0.995, ON));

		DatabaseIdentity read = DatabaseIdentityFile.read(dir);

		assertEquals(DatabaseIdentity.Kind.CUSTOM, read.kind());
		assertEquals(InputRule.DEFAULT, read.inputRule());
		assertEquals(0.995, read.threshold());
		assertEquals(ON, read.verifiedOn());
		float[][] back = read.customVectors();
		assertEquals(16, back.length);
		for (int p = 0; p < 16; p++) {
			assertEquals(1024, back[p].length);
			for (int i = 0; i < 1024; i++) {
				assertEquals(Float.floatToRawIntBits(vectors[p][i]),
					Float.floatToRawIntBits(back[p][i]), "probe " + p + " value " + i);
			}
		}
		assertEquals("16", properties(dir).getProperty("identity.probeCount"));
		assertNull(properties(dir).getProperty("identity.modelId"));
	}

	@Test
	void customIdentityKeepsItsOwnCopyOfTheVectors() {
		float[][] vectors = probes(16);
		float[] first = vectors[0].clone();
		DatabaseIdentity identity = DatabaseIdentity.custom(vectors, InputRule.DEFAULT, 0.995, ON);
		vectors[0][0] = 9f;
		identity.customVectors()[0][1] = 9f;
		assertArrayEquals(first, identity.customVectors()[0]);
	}

	@Test
	void noIdentityWithRowsIsLegacyUnscanned(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.clean(dir);
		byte[] before = Files.readAllBytes(dir.resolve("embedding-bsim.properties"));

		DatabaseIdentity read = DatabaseIdentityFile.read(dir);

		assertEquals(DatabaseIdentity.Kind.LEGACY_UNSCANNED, read.kind());
		assertSame(DatabaseIdentity.LEGACY_UNSCANNED, read);
		assertNull(read.scan());
		assertArrayEquals(before, Files.readAllBytes(dir.resolve("embedding-bsim.properties")));
	}

	@Test
	void scanOfTrimmedBodiesIsClean(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.clean(dir);
		RecordingMonitor monitor = new RecordingMonitor();

		Clock clock = Clock.fixed(Instant.parse("2026-01-02T23:59:59Z"), ZoneOffset.UTC);

		DatabaseIdentity scanned = DatabaseIdentityFile.readScanning(dir, monitor, clock);

		assertEquals(DatabaseIdentity.Kind.LEGACY_CLEAN, scanned.kind());
		assertEquals(3, scanned.scan().rows());
		assertEquals(0, scanned.scan().differing());
		assertTrue(monitor.messages.contains("Checking stored functions"), monitor.messages::toString);
		assertEquals(Files.size(dir.resolve("functions.tsv")), monitor.maximum);
		Properties written = properties(dir);
		assertEquals("3", written.getProperty("legacy.scan.rows"));
		assertEquals("0", written.getProperty("legacy.scan.differing"));
		assertEquals(Long.toString(Files.size(dir.resolve("functions.tsv"))),
			written.getProperty("legacy.scan.functionsSize"));
		assertEquals(
			Long.toString(Files.getLastModifiedTime(dir.resolve("functions.tsv")).toMillis()),
			written.getProperty("legacy.scan.functionsModified"));
		assertEquals("2026-01-02", written.getProperty("legacy.scan.on"));
		assertEquals("1", written.getProperty("version"));

		DatabaseIdentity read = DatabaseIdentityFile.read(dir);
		assertEquals(DatabaseIdentity.Kind.LEGACY_CLEAN, read.kind());
		assertEquals(scanned.scan(), read.scan());
	}

	@Test
	void scanCountsDifferingBodies(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.withDiffering(dir);

		DatabaseIdentity scanned = DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);

		assertEquals(DatabaseIdentity.Kind.LEGACY_DIFFERING, scanned.kind());
		assertEquals(6, scanned.scan().rows());
		assertEquals(3, scanned.scan().differing());
		BodyScanResult direct =
			LocalEmbeddingBsimStore.scanStoredBodies(dir, TaskMonitor.DUMMY);
		assertEquals(scanned.scan(), direct);
	}

	@Test
	void scanRunsOnceAndIsCached(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.clean(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		// 2 is neither what the scan found (0) nor what a new scan would find.
		editProperties(dir, p -> p.setProperty("legacy.scan.differing", "2"));

		DatabaseIdentity again = DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);

		assertEquals(DatabaseIdentity.Kind.LEGACY_DIFFERING, again.kind());
		assertEquals(3, again.scan().rows());
		assertEquals(2, again.scan().differing());
	}

	@Test
	void scanCacheIsIgnoredWhenFunctionsFileChanged(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.clean(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		LegacyDatabaseFixture.appendRow(dir,
			LegacyDatabaseFixture.v3Row("appended", 0x9000, "int appended(void) {}\u3000"));

		assertEquals(DatabaseIdentity.Kind.LEGACY_UNSCANNED, DatabaseIdentityFile.read(dir).kind());

		DatabaseIdentity rescanned = DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		assertEquals(DatabaseIdentity.Kind.LEGACY_DIFFERING, rescanned.kind());
		assertEquals(4, rescanned.scan().rows());
		assertEquals(1, rescanned.scan().differing());
		assertEquals(DatabaseIdentity.Kind.LEGACY_DIFFERING, DatabaseIdentityFile.read(dir).kind());
	}

	@Test
	void unreadableScanCacheIsScannedAgain(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.clean(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		Properties scanned = properties(dir);
		for (Consumer<Properties> edit : List.<Consumer<Properties>> of(
			p -> p.setProperty("legacy.scan.rows", "many"),
			p -> p.setProperty("legacy.scan.differing", "5"),
			p -> p.setProperty("legacy.scan.rows", "-1"),
			p -> p.remove("legacy.scan.functionsSize"))) {
			Properties broken = new Properties();
			broken.putAll(scanned);
			edit.accept(broken);
			storeProperties(dir, broken);

			assertEquals(DatabaseIdentity.Kind.LEGACY_UNSCANNED,
				DatabaseIdentityFile.read(dir).kind(), broken::toString);
			assertEquals(DatabaseIdentity.Kind.LEGACY_CLEAN,
				DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY).kind());
		}
		assertThrows(IllegalArgumentException.class, () -> new BodyScanResult(3, 5, 100, 5));
	}

	@Test
	void cancelledScanWritesNothing(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.withDiffering(dir);
		byte[] before = Files.readAllBytes(dir.resolve("embedding-bsim.properties"));

		assertThrows(CancelledException.class,
			() -> DatabaseIdentityFile.readScanning(dir, new CancelledMonitor()));

		assertArrayEquals(before, Files.readAllBytes(dir.resolve("embedding-bsim.properties")));
		assertTrue(properties(dir).stringPropertyNames()
				.stream()
				.noneMatch(name -> name.startsWith("legacy.")));
	}

	@Test
	void scanCancelledAfterItsFirst1000LinesWritesNothing(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.withDiffering(dir);
		StringBuilder rows = new StringBuilder();
		for (int i = 0; i < 1500; i++) {
			rows.append(LegacyDatabaseFixture.v3Row("f" + i, 0x10000 + i, "int f" + i + "(void) {}"))
					.append('\n');
		}
		Files.writeString(dir.resolve("functions.tsv"), rows, StandardCharsets.UTF_8,
			StandardOpenOption.APPEND);
		byte[] before = Files.readAllBytes(dir.resolve("embedding-bsim.properties"));
		CancelOnSecondCheck monitor = new CancelOnSecondCheck();

		assertThrows(CancelledException.class,
			() -> DatabaseIdentityFile.readScanning(dir, monitor));

		// The first check passes before any line is read; the second, after 1000 lines, cancels.
		assertEquals(2, monitor.checks);
		assertArrayEquals(before, Files.readAllBytes(dir.resolve("embedding-bsim.properties")));
	}

	@Test
	void storedBodyDiffersFollowsWhatEBSimNowSends() {
		assertFalse(LocalEmbeddingBsimStore.storedBodyDiffers("int f(void) {}"));
		assertTrue(LocalEmbeddingBsimStore.storedBodyDiffers("int f(void) {}\u00A0"));
		assertTrue(LocalEmbeddingBsimStore.storedBodyDiffers("\u3000"));
		assertTrue(LocalEmbeddingBsimStore.storedBodyDiffers("\nint f(void) {}"));
		assertFalse(LocalEmbeddingBsimStore.storedBodyDiffers("a \n b"));
		// String.trim() removes control characters that trim-v1 keeps: what EBSim sends is the
		// body as loaded, which has lost them, so the row differs.
		assertTrue(LocalEmbeddingBsimStore.storedBodyDiffers("\u0001int f(void) {}"));
	}

	@Test
	void reembedOfferIsRemembered(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.withDiffering(dir);
		assertEquals(Optional.empty(), DatabaseIdentityFile.reembedOffered(dir));

		DatabaseIdentityFile.markReembedOffered(dir, ON);

		assertEquals(Optional.of(ON), DatabaseIdentityFile.reembedOffered(dir));
		assertEquals("2026-11-25", properties(dir).getProperty("legacy.reembedOffered"));
	}

	@Test
	void concurrentOffersHaveOnlyOneDurableClaim(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.withDiffering(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		var start = new CountDownLatch(1);
		try (var workers = Executors.newFixedThreadPool(2)) {
			var first = workers.submit(() -> {
				start.await();
				return DatabaseIdentityFile.claimReembedOffer(dir);
			});
			var second = workers.submit(() -> {
				start.await();
				return DatabaseIdentityFile.claimReembedOffer(dir.resolve("."));
			});
			start.countDown();
			assertNotEquals(first.get(5, TimeUnit.SECONDS), second.get(5, TimeUnit.SECONDS));
		}
		assertTrue(DatabaseIdentityFile.reembedOffered(dir).isPresent());
		assertFalse(DatabaseIdentityFile.claimReembedOffer(dir));
	}

	@Test
	void rebuildAndReconfigureKeepTheClaimAndTheirMetadata(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.withDiffering(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		byte[] before = Files.readAllBytes(dir.resolve("embedding-bsim.properties"));
		assertTrue(DatabaseIdentityFile.claimReembedOffer(dir));
		try (var rebuild = DatabaseWriteLock.acquire(dir, "rebuild")) {
			assertFalse(DatabaseIdentityFile.claimReembedOffer(dir));
			assertArrayEquals(before, Files.readAllBytes(dir.resolve("embedding-bsim.properties")));
			DatabaseIdentityFile.write(dir,
				DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, 0.995, ON),
				"rebuilt-model", rebuild);
		}
		LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(dir, "http://new.example:8080",
			"another-model", LegacyDatabaseFixture.DIMENSION));
		assertTrue(DatabaseIdentityFile.reembedOffered(dir).isPresent());
		assertFalse(DatabaseIdentityFile.claimReembedOffer(dir));
		assertEquals("rebuilt-model", properties(dir).getProperty("modelId"));
		assertEquals("http://new.example:8080", properties(dir).getProperty("serverAddress"));
		assertEquals(DatabaseIdentity.Kind.PUBLISHED, DatabaseIdentityFile.read(dir).kind());
	}

	@Test
	void runningRebuildDefersAnUnclaimedOffer(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.withDiffering(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		try (var rebuild = DatabaseWriteLock.acquire(dir, "rebuild")) {
			assertFalse(DatabaseIdentityFile.claimReembedOffer(dir));
			assertTrue(DatabaseIdentityFile.reembedOffered(dir).isEmpty());
		}
		assertTrue(DatabaseIdentityFile.claimReembedOffer(dir));
	}

	@Test
	void completedRebuildDoesNotConsumeAnOfferFromAStaleReport(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.withDiffering(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		try (var rebuild = DatabaseWriteLock.acquire(dir, "rebuild")) {
			DatabaseIdentityFile.write(dir,
				DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, 0.995, ON), rebuild);
		}
		assertFalse(DatabaseIdentityFile.claimReembedOffer(dir));
		assertTrue(DatabaseIdentityFile.reembedOffered(dir).isEmpty());
	}

	@Test
	void existingOfferPropertyPreventsAnotherClaim(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.withDiffering(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		DatabaseIdentityFile.markReembedOffered(dir, ON);
		assertFalse(DatabaseIdentityFile.claimReembedOffer(dir));
		assertEquals(Optional.of(ON), DatabaseIdentityFile.reembedOffered(dir));
	}

	@Test
	void noIdentityWithoutRowsIsNewEmpty(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.clean(dir);
		Files.writeString(dir.resolve("functions.tsv"), "# Embedding BSim function records v1\n",
			StandardCharsets.UTF_8);

		assertSame(DatabaseIdentity.NEW_EMPTY, DatabaseIdentityFile.read(dir));
		assertSame(DatabaseIdentity.NEW_EMPTY,
			DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY));

		Files.delete(dir.resolve("functions.tsv"));
		assertSame(DatabaseIdentity.NEW_EMPTY, DatabaseIdentityFile.read(dir));
	}

	@Test
	void identityWinsOverTheScanCache(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.withDiffering(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		DatabaseIdentityFile.write(dir,
			DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, 0.995, ON));

		assertEquals(DatabaseIdentity.Kind.PUBLISHED, DatabaseIdentityFile.read(dir).kind());
		assertEquals(DatabaseIdentity.Kind.PUBLISHED,
			DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY).kind());
		assertEquals("3", properties(dir).getProperty("legacy.scan.differing"));
	}

	@Test
	void writeKeepsEveryOtherProperty(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.clean(dir);
		editProperties(dir, p -> p.setProperty("someFutureField", "kept"));

		DatabaseIdentityFile.write(dir,
			DatabaseIdentity.custom(probes(16), InputRule.DEFAULT, 0.995, ON));
		DatabaseIdentityFile.write(dir,
			DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, 0.995, ON));

		Properties written = properties(dir);
		assertEquals(LegacyDatabaseFixture.SERVER_ADDRESS, written.getProperty("serverAddress"));
		assertEquals(LegacyDatabaseFixture.MODEL_ID, written.getProperty("modelId"));
		assertEquals(Integer.toString(LegacyDatabaseFixture.DIMENSION),
			written.getProperty("dimension"));
		assertEquals("kept", written.getProperty("someFutureField"));
		// Switching from custom to published leaves no probe behind.
		assertNull(written.getProperty("identity.probeCount"));
		assertNull(written.getProperty("identity.probe.0"));
		try (var files = Files.list(dir)) {
			assertEquals(List.of("embedding-bsim.properties", "functions.tsv"),
				files.map(path -> path.getFileName().toString()).sorted().toList());
		}
	}

	@Test
	void writeRefusesKindsThatAreNotAnIdentity(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.clean(dir);
		assertThrows(IllegalArgumentException.class,
			() -> DatabaseIdentityFile.write(dir, DatabaseIdentity.NEW_EMPTY));
		assertThrows(IllegalArgumentException.class,
			() -> DatabaseIdentityFile.write(dir, DatabaseIdentity.invalid("broken")));
	}

	@Test
	void customIdentityHoldsOneVectorPerShippedProbe() {
		assertEquals(16, FingerprintManifest.PUBLISHED_PROBE_COUNT);
		assertThrows(IllegalArgumentException.class,
			() -> DatabaseIdentity.custom(probes(15), InputRule.DEFAULT, 0.995, ON));
		assertThrows(IllegalArgumentException.class,
			() -> DatabaseIdentity.custom(probes(17), InputRule.DEFAULT, 0.995, ON));
	}

	@Test
	void writeRefusesProbesOfAnotherDimension(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.clean(dir);
		byte[] before = Files.readAllBytes(dir.resolve("embedding-bsim.properties"));
		float[][] wide = new float[16][LegacyDatabaseFixture.DIMENSION + 1];
		for (float[] vector : wide) {
			vector[0] = 1f;
		}

		IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
			() -> DatabaseIdentityFile.write(dir,
				DatabaseIdentity.custom(wide, InputRule.DEFAULT, 0.995, ON)));

		assertTrue(refused.getMessage().contains("dimension"), refused::getMessage);
		assertArrayEquals(before, Files.readAllBytes(dir.resolve("embedding-bsim.properties")));
	}

	@Test
	void identityRefusesWhatReadWouldReject() {
		for (double threshold : new double[] { 0.0, -0.5, 1.0000001, Double.NaN,
			Double.POSITIVE_INFINITY }) {
			assertThrows(IllegalArgumentException.class,
				() -> DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, threshold, ON),
				Double.toString(threshold));
			assertThrows(IllegalArgumentException.class,
				() -> DatabaseIdentity.custom(probes(16), InputRule.DEFAULT, threshold, ON),
				Double.toString(threshold));
		}
		assertEquals(1.0,
			DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, 1.0, ON).threshold());
		for (float bad : new float[] { Float.NaN, Float.POSITIVE_INFINITY,
			Float.NEGATIVE_INFINITY }) {
			float[][] vectors = probes(16);
			vectors[5][2] = bad;
			assertThrows(IllegalArgumentException.class,
				() -> DatabaseIdentity.custom(vectors, InputRule.DEFAULT, 0.995, ON),
				Float.toString(bad));
		}
		for (String verifiedBy : new String[] { "", "  " }) {
			assertThrows(IllegalArgumentException.class,
				() -> new DatabaseIdentity(DatabaseIdentity.Kind.PUBLISHED, PUBLISHED_ID, null,
					InputRule.DEFAULT, 0.995, ON, verifiedBy, null, null));
		}
	}

	@Test
	void updateModelIdChangesOnlyTheListedName(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.clean(dir);
		DatabaseIdentityFile.write(dir,
			DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, 0.995, ON));

		DatabaseIdentityFile.updateModelId(dir, "busta:q8_0");

		assertEquals("busta:q8_0", properties(dir).getProperty("modelId"));
		assertEquals(PUBLISHED_ID, DatabaseIdentityFile.read(dir).modelId());
	}

	@Test
	void createOnExistingDatabaseKeepsIdentity(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.withDiffering(dir);
		DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		DatabaseIdentityFile.markReembedOffered(dir, ON);
		DatabaseIdentityFile.write(dir,
			DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, 0.995, ON));
		Properties before = properties(dir);

		LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(dir, "http://10.0.0.5:8080",
			LegacyDatabaseFixture.MODEL_ID, LegacyDatabaseFixture.DIMENSION));

		Properties after = properties(dir);
		assertKept(before, after, "identity.", 6);
		assertKept(before, after, "legacy.", 6);
		assertEquals("http://10.0.0.5:8080", after.getProperty("serverAddress"));
		assertEquals("2", after.getProperty("version"));
		assertEquals(DatabaseIdentity.Kind.PUBLISHED, DatabaseIdentityFile.read(dir).kind());
	}

	@Test
	void createOnExistingLegacyDatabaseKeepsItsScan(@TempDir Path dir) throws Exception {
		LegacyDatabaseFixture.withDiffering(dir);
		DatabaseIdentity scanned = DatabaseIdentityFile.readScanning(dir, TaskMonitor.DUMMY);
		DatabaseIdentityFile.markReembedOffered(dir, ON);
		Properties before = properties(dir);

		LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(dir, "http://10.0.0.5:8080",
			LegacyDatabaseFixture.MODEL_ID, LegacyDatabaseFixture.DIMENSION));

		assertKept(before, properties(dir), "legacy.", 6);
		assertEquals("1", properties(dir).getProperty("version"));
		// create does not touch functions.tsv, so the cached scan is still current.
		assertEquals(scanned, DatabaseIdentityFile.read(dir));
		assertEquals(Optional.of(ON), DatabaseIdentityFile.reembedOffered(dir));
	}

	@Test
	void corruptIdentityReadsAsInvalid(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.clean(dir);
		DatabaseIdentityFile.write(dir,
			DatabaseIdentity.custom(probes(16), InputRule.DEFAULT, 0.995, ON));
		Properties good = properties(dir);

		assertInvalid(dir, good, p -> p.setProperty("identity.kind", "other"));
		assertInvalid(dir, good, p -> p.setProperty("identity.probe.4", "not base64!"));
		assertInvalid(dir, good, p -> p.setProperty("identity.probe.4", "AAA"));
		assertInvalid(dir, good, p -> p.setProperty("identity.probeCount", "15"));
		assertInvalid(dir, good, p -> p.setProperty("identity.probeCount", "17"));
		assertInvalid(dir, good, p -> p.setProperty("identity.probeCount", "lots"));
		assertInvalid(dir, good, p -> p.setProperty("identity.inputRule", "trim-v9"));
		assertInvalid(dir, good, p -> p.setProperty("identity.threshold", "NaN"));
		assertInvalid(dir, good, p -> p.setProperty("identity.verifiedOn", "yesterday"));
		assertInvalid(dir, good, p -> p.remove("identity.verifiedBy"));
		assertInvalid(dir, good, p -> {
			p.setProperty("identity.kind", "published");
			p.remove("identity.modelId");
		});
		// A probe of one value (1.0f) among probes of eight.
		assertInvalid(dir, good, p -> p.setProperty("identity.probe.2", "AACAPw=="));
		assertInvalid(dir, good, p -> p.setProperty("identity.probe.2", ""));
		// One probe cleanly removed: the count and the entries agree, but it is not 16.
		assertInvalid(dir, good, p -> {
			p.setProperty("identity.probeCount", "15");
			p.remove("identity.probe.15");
		});
		assertInvalid(dir, good, p -> {
			p.setProperty("identity.probeCount", "1");
			for (int i = 1; i < 16; i++) {
				p.remove("identity.probe." + i);
			}
		});
		// Every probe one value longer than the database's dimension.
		float[] longer = new float[LegacyDatabaseFixture.DIMENSION + 1];
		longer[0] = 1f;
		assertInvalid(dir, good, p -> {
			for (int i = 0; i < 16; i++) {
				p.setProperty("identity.probe." + i, littleEndian(longer));
			}
		});
		// The same probes in a database of another dimension.
		assertInvalid(dir, good, p -> p.setProperty("dimension", "1024"));
		assertInvalid(dir, good, p -> p.setProperty("dimension", "wide"));
		float[] withNaN = new float[LegacyDatabaseFixture.DIMENSION];
		withNaN[3] = Float.NaN;
		assertInvalid(dir, good, p -> p.setProperty("identity.probe.2", littleEndian(withNaN)));
	}

	@Test
	void propertiesHoldNoSecret(@TempDir Path dir) throws IOException {
		LegacyDatabaseFixture.clean(dir);
		DatabaseIdentityFile.write(dir,
			DatabaseIdentity.custom(probes(16), InputRule.DEFAULT, 0.995, ON));
		DatabaseIdentityFile.markReembedOffered(dir, ON);

		String text = Files.readString(dir.resolve("embedding-bsim.properties"));

		assertFalse(text.contains("Bearer"));
		assertFalse(text.contains("apiKey"));
	}

	@Test
	void factoriesSetKindsAndScan() {
		BodyScanResult clean = new BodyScanResult(3, 0, 100, 5);
		BodyScanResult differing = new BodyScanResult(3, 1, 100, 5);
		assertEquals(DatabaseIdentity.Kind.LEGACY_CLEAN, DatabaseIdentity.legacy(clean).kind());
		assertEquals(DatabaseIdentity.Kind.LEGACY_DIFFERING,
			DatabaseIdentity.legacy(differing).kind());
		assertEquals(differing, DatabaseIdentity.legacy(differing).scan());
		assertNull(DatabaseIdentity.LEGACY_UNSCANNED.scan());
		assertNull(DatabaseIdentity.NEW_EMPTY.scan());
		DatabaseIdentity invalid = DatabaseIdentity.invalid("bad record");
		assertEquals(DatabaseIdentity.Kind.INVALID, invalid.kind());
		assertEquals("bad record", invalid.problem());
		assertThrows(IllegalArgumentException.class,
			() -> new DatabaseIdentity(DatabaseIdentity.Kind.NEW_EMPTY, null, null, null,
				Double.NaN, null, null, clean, null));
	}

	/** Every {@code prefix} key of {@code before} (exactly {@code count} of them) is unchanged. */
	private static void assertKept(Properties before, Properties after, String prefix, int count) {
		List<String> names = before.stringPropertyNames()
				.stream()
				.filter(name -> name.startsWith(prefix))
				.toList();
		assertEquals(count, names.size(), names::toString);
		for (String name : names) {
			assertEquals(before.getProperty(name), after.getProperty(name), name);
		}
	}

	private static void assertInvalid(Path dir, Properties good, Consumer<Properties> edit)
			throws IOException {
		Properties broken = new Properties();
		broken.putAll(good);
		edit.accept(broken);
		storeProperties(dir, broken);
		DatabaseIdentity read = DatabaseIdentityFile.read(dir);
		assertEquals(DatabaseIdentity.Kind.INVALID, read.kind(), broken::toString);
		assertNotNull(read.problem());
		assertFalse(read.problem().isBlank());
	}

	private static String littleEndian(float[] values) {
		ByteBuffer buffer = ByteBuffer.allocate(values.length * Float.BYTES)
				.order(ByteOrder.LITTLE_ENDIAN);
		for (float value : values) {
			buffer.putFloat(value);
		}
		return Base64.getEncoder().encodeToString(buffer.array());
	}

	private static float[][] probes(int count) {
		float[][] vectors = new float[count][LegacyDatabaseFixture.DIMENSION];
		Random random = new Random(3);
		for (float[] vector : vectors) {
			for (int i = 0; i < vector.length; i++) {
				vector[i] = random.nextFloat();
			}
		}
		return vectors;
	}

	private static Properties properties(Path dir) throws IOException {
		Properties properties = new Properties();
		try (Reader reader =
			Files.newBufferedReader(dir.resolve("embedding-bsim.properties"), StandardCharsets.UTF_8)) {
			properties.load(reader);
		}
		return properties;
	}

	private static void editProperties(Path dir, Consumer<Properties> edit) throws IOException {
		Properties properties = properties(dir);
		edit.accept(properties);
		storeProperties(dir, properties);
	}

	private static void storeProperties(Path dir, Properties properties) throws IOException {
		try (var writer =
			Files.newBufferedWriter(dir.resolve("embedding-bsim.properties"), StandardCharsets.UTF_8)) {
			properties.store(writer, null);
		}
	}

	private static final class RecordingMonitor extends TaskMonitorAdapter {
		final List<String> messages = new ArrayList<>();
		long maximum;

		@Override
		public void setMessage(String message) {
			messages.add(message);
		}

		@Override
		public void initialize(long max) {
			maximum = max;
		}
	}

	private static final class CancelOnSecondCheck extends TaskMonitorAdapter {
		int checks;

		@Override
		public void checkCancelled() throws CancelledException {
			if (++checks >= 2) {
				throw new CancelledException();
			}
		}
	}

	private static final class CancelledMonitor extends TaskMonitorAdapter {
		@Override
		public boolean isCancelled() {
			return true;
		}

		@Override
		public void checkCancelled() throws CancelledException {
			throw new CancelledException();
		}
	}
}
