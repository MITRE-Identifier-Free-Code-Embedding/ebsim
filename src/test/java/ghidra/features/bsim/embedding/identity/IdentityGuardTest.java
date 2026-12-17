package ghidra.features.bsim.embedding.identity;

import static ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.inputs;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.BsimLikeResponse;
import ghidra.features.bsim.embedding.core.EmbeddingProvider;
import ghidra.features.bsim.embedding.headless.HeadlessResultWriter;
import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.Reply;
import ghidra.features.bsim.embedding.identity.IdentityDecision.Severity;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.naming.SourceMatchNameOptions;
import ghidra.features.bsim.embedding.naming.StoredMatchNameService;
import ghidra.features.bsim.embedding.program.ProgramEmbeddingService;
import ghidra.features.bsim.embedding.source.RepoFetcher;
import ghidra.features.bsim.embedding.source.RepoIngestRequest;
import ghidra.features.bsim.embedding.source.RepoIngestResult;
import ghidra.features.bsim.embedding.source.RepoIngestSource;
import ghidra.features.bsim.embedding.source.SourceRepoIngestService;
import ghidra.features.bsim.embedding.store.DatabaseWriteLock;
import ghidra.features.bsim.embedding.store.EmbeddingDataSource;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/**
 * {@link IdentityGuard} and the store's identity gate, against a fake server that answers the
 * probes of a synthetic 16-probe manifest (seeded random unit vectors, set through
 * {@link FingerprintManifest#MANIFEST_PROPERTY}).
 */
class IdentityGuardTest {

	private static final String P = SyntheticManifest.MODEL_ID;
	private static final int PROBES = FingerprintManifest.PUBLISHED_PROBE_COUNT;
	private static final int DIM = LegacyDatabaseFixture.DIMENSION;
	private static final String MODEL = LegacyDatabaseFixture.MODEL_ID;
	private static final long MANIFEST_SEED = 41;
	private static final long CUSTOM_SEED = 42;
	private static final long OTHER_SEED = 43;
	private static final String RECORDED_PUBLISHED = "Recorded " + P + " as this database's model.";
	private static final AtomicLong NEXT_ADDRESS = new AtomicLong(0x10000);

	@TempDir
	Path tmp;

	private FingerprintManifest manifest;

	@BeforeEach
	void setUp() throws Exception {
		IdentityGuard.clearSearchFailuresForTests();
		FingerprintChecker.clearCacheForTests();
		FingerprintManifest.resetShippedForTests();
		String json = SyntheticManifest.json(MANIFEST_SEED, PROBES, DIM, 0.995);
		manifest = FingerprintManifest.parse(json);
		Path file = SyntheticManifest.write(tmp.resolve("manifest"), json);
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, file.toString());
	}

	@AfterEach
	void tearDown() {
		IdentityGuard.searchClock = System::nanoTime;
		IdentityGuard.clearSearchFailuresForTests();
		System.clearProperty(FingerprintManifest.MANIFEST_PROPERTY);
		FingerprintManifest.resetShippedForTests();
		FingerprintChecker.clearCacheForTests();
	}

	@Test
	void completedSearchNeverPairsAnOldMatchWithReplacementVectors() throws Exception {
		try (FakeEmbeddingServer published = publishedServer();
				FakeEmbeddingServer replacement = serverAnswering(CUSTOM_SEED)) {
			var config = newDatabase(tmp.resolve("db"), published);
			var store = LocalEmbeddingBsimStore.open(config);
			store.addFunctions(List.of(fn("stored")), provider(published), TaskMonitor.DUMMY);
			var snapshot = IdentityGuard.searchSnapshot(config);
			var check = IdentityGuard.checkForSearch(config, provider(published), TaskMonitor.DUMMY);
			assertEquals(Severity.OK, check.decision().severity());
			VectorRebuilder.rebuild(config, provider(replacement), IdentityConsent.ALLOW, TaskMonitor.DUMMY);
			assertTrue(store.query(List.of(fn("query")), provider(published), 3).totalmatch() > 0);
			var completed = IdentityGuard.reportAfterSearch(config, provider(published), check, snapshot);
			assertEquals(Severity.WARNING, completed.lastServerDecision().orElseThrow().severity());
			assertNotEquals(FingerprintResult.Verdict.PUBLISHED, completed.lastServerVerdict().orElse(null));
		}
	}

	@Test
	void completedSearchWarnsEvenWhenAReplacementAlsoRecordsThePublishedModel() throws Exception {
		try (FakeEmbeddingServer published = publishedServer()) {
			var config = newDatabase(tmp.resolve("db"), published);
			var store = LocalEmbeddingBsimStore.open(config);
			store.addFunctions(List.of(fn("stored")), provider(published), TaskMonitor.DUMMY);
			var snapshot = IdentityGuard.searchSnapshot(config);
			var check = IdentityGuard.checkForSearch(config, provider(published), TaskMonitor.DUMMY);
			assertEquals(Severity.OK, check.decision().severity());
			VectorRebuilder.rebuild(config, provider(published), IdentityConsent.DENY, TaskMonitor.DUMMY);
			var result = IdentityGuard.reportAfterSearch(config, provider(published), check, snapshot);
			assertEquals(Severity.WARNING, result.lastServerDecision().orElseThrow().severity());
			assertTrue(result.lastServerVerdict().isEmpty());
		}
	}

	@Test
	void interruptedFinalizationWarnsEvenWithReadableOldIdentityAndNewVectors() throws Exception {
		try (FakeEmbeddingServer published = publishedServer();
				FakeEmbeddingServer replacement = serverAnswering(CUSTOM_SEED)) {
			var config = newDatabase(tmp.resolve("db"), published);
			var store = LocalEmbeddingBsimStore.open(config);
			store.addFunctions(List.of(fn("stored")), provider(published), TaskMonitor.DUMMY);
			byte[] configBefore = propertiesBytes(config);
			VectorRebuilder.rebuild(config, provider(replacement), IdentityConsent.ALLOW, TaskMonitor.DUMMY);
			Files.write(config.directory().resolve(LocalEmbeddingBsimStore.CONFIG_FILE_NAME), configBefore);
			Files.writeString(config.directory().resolve(DatabaseWriteLock.FILE_NAME), "rebuild finalization\n");
			var decision = IdentityGuard.verifyForSearch(config, provider(published), TaskMonitor.DUMMY);
			assertEquals(Severity.WARNING, decision.severity());
			assertTrue(store.query(List.of(fn("query")), provider(published), 3).totalmatch() > 0);
			var report = IdentityGuard.report(config);
			assertTrue(report.lastServerVerdict().isEmpty());
			assertTrue(report.lastServerDecision().orElseThrow().message().contains("finalization"));
			var completed = IdentityGuard.reportAfterSearch(config, IdentityGuard.searchSnapshot(config), null);
			assertTrue(completed.lastServerVerdict().isEmpty());
			assertArrayEquals(configBefore, propertiesBytes(config));
		}
	}

	@Test
	void completedSearchReportsItsOwnWarningWhenTheShippedManifestIsMissing() throws Exception {
		try (FakeEmbeddingServer published = publishedServer()) {
			var config = newDatabase(tmp.resolve("db"), published);
			var store = LocalEmbeddingBsimStore.open(config);
			store.addFunctions(List.of(fn("stored")), provider(published), TaskMonitor.DUMMY);
			FingerprintChecker.clearCacheForTests();
			System.clearProperty(FingerprintManifest.MANIFEST_PROPERTY);
			FingerprintManifest.resetShippedForTests();
			var snapshot = IdentityGuard.searchSnapshot(config);
			var check = IdentityGuard.checkForSearch(config, provider(published), TaskMonitor.DUMMY);
			assertNotEquals(Severity.OK, check.decision().severity());
			assertTrue(check.decision().message().contains("no usable fingerprint manifest"),
				check.decision().message());
			BsimLikeResponse response = store.query(List.of(fn("query")), provider(published), 3);
			var completed = IdentityGuard.reportAfterSearch(config, provider(published), check, snapshot);
			assertEquals(check.decision(), completed.lastServerDecision().orElseThrow());
			assertEquals(FingerprintResult.Verdict.CHECK_FAILED, completed.lastServerVerdict().orElseThrow());
			try (var writer = HeadlessResultWriter.open(null, false)) {
				JsonObject server = JsonParser.parseString(
					writer.writeSearchResults("search-program", response, completed)).getAsJsonObject()
						.getAsJsonObject("identity").getAsJsonObject("server");
				assertEquals("check-failed", server.get("verdict").getAsString());
				assertEquals(check.decision().severity().name().toLowerCase(Locale.ROOT),
					server.get("severity").getAsString());
				assertEquals(check.decision().message(), server.get("message").getAsString());
			}
		}
	}

	@Test
	void overlappingProbeDoesNotChangeACompletedSearchsVerdict() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			var config = newDatabase(tmp.resolve("db"), server);
			var store = LocalEmbeddingBsimStore.open(config);
			store.addFunctions(List.of(fn("stored")), provider(server), TaskMonitor.DUMMY);
			FingerprintChecker.forget(provider(server));
			server.vectorFor(byProbe(SyntheticManifest.vectors(CUSTOM_SEED, PROBES, DIM)));
			var snapshot = IdentityGuard.searchSnapshot(config);
			var check = IdentityGuard.checkForSearch(config, provider(server), TaskMonitor.DUMMY);
			assertEquals(Severity.WARNING, check.decision().severity());
			assertEquals(Optional.of(FingerprintResult.Verdict.DIFFERENT), check.verdict());
			assertTrue(store.query(List.of(fn("query")), provider(server), 3).totalmatch() > 0);
			// Another probe of the same endpoint, model and key finishes before the report.
			server.vectorFor(byProbe(manifest.vectors()));
			assertEquals(FingerprintResult.Verdict.PUBLISHED,
				FingerprintChecker.check(provider(server), manifest, null).verdict());
			var completed = IdentityGuard.reportAfterSearch(config, provider(server), check, snapshot);
			assertEquals(check.decision(), completed.lastServerDecision().orElseThrow());
			assertEquals(check.verdict(), completed.lastServerVerdict());
		}
	}

	@Test
	void overlappingProbeDoesNotChangeACompletedReadOnlySearchsVerdict() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			var config = newDatabase(tmp.resolve("db"), server);
			var store = LocalEmbeddingBsimStore.open(config);
			var provider = provider(server);
			store.addFunctions(List.of(fn("stored")), provider, TaskMonitor.DUMMY);
			FingerprintChecker.forget(provider);
			server.vectorFor(byProbe(SyntheticManifest.vectors(CUSTOM_SEED, PROBES, DIM)));
			var snapshot = IdentityGuard.searchSnapshot(config);
			var check = IdentityGuard.checkForSearchReadOnly(config, provider, TaskMonitor.DUMMY);
			assertEquals(Severity.WARNING, check.decision().severity());
			assertEquals(Optional.of(FingerprintResult.Verdict.DIFFERENT), check.verdict());
			assertTrue(store.query(List.of(fn("query")), provider, 3).totalmatch() > 0);

			server.vectorFor(byProbe(manifest.vectors()));
			assertEquals(FingerprintResult.Verdict.PUBLISHED,
				FingerprintChecker.check(provider, manifest, null).verdict());
			var completed = IdentityGuard.reportAfterSearch(config, Optional.of(check), snapshot, null);
			assertEquals(check.decision(), completed.lastServerDecision().orElseThrow());
			assertEquals(check.verdict(), completed.lastServerVerdict());
		}
	}

	@Test
	void replacedLockIsNeverOwnedOrRemovedByThePreviousHolder() throws Exception {
		Path dir = Files.createDirectories(tmp.resolve("db"));
		try (var old = DatabaseWriteLock.acquire(dir, "append functions")) {
			Path file = DatabaseWriteLock.held(dir).orElseThrow();
			String guidance = DatabaseWriteLock.refusalMessage(file);
			Files.move(file, dir.resolve("retired-lock"));
			try (var replacement = DatabaseWriteLock.acquire(dir, "configure")) {
				boolean heldByOld = old.holds(dir);
				old.close();
				assertFalse(heldByOld);
				assertTrue(replacement.holds(dir));
				assertTrue(guidance.contains("database write"));
				assertTrue(guidance.contains("Make sure no EBSim process is using the database"));
			}
		}
	}

	@Test
	void appendStopsIfItsWriteLockIsReplacedBeforeTheCommit() throws Exception {
		try (FakeEmbeddingServer published = publishedServer()) {
			var config = newDatabase(tmp.resolve("db"), published);
			var store = LocalEmbeddingBsimStore.open(config);
			byte[] original = functionsBytes(config);
			var replacement = new AtomicReference<DatabaseWriteLock>();
			var monitor = new TaskMonitorAdapter(true) {
				@Override
				public void checkCancelled() throws CancelledException {
					super.checkCancelled();
					var file = DatabaseWriteLock.held(config.directory());
					if (file.isPresent() && replacement.get() == null) {
						assertDoesNotThrow(() -> {
							if (Files.readString(file.orElseThrow()).startsWith("append functions")) {
								Files.move(file.orElseThrow(), tmp.resolve("retired-lock"));
								replacement.set(DatabaseWriteLock.acquire(config.directory(), "configure"));
							}
						});
					}
				}
			};
			try {
				assertThrows(IOException.class, () -> store.addFunctions(
					List.of(fn("never-appended")), provider(published), monitor));
				assertNotNull(replacement.get());
				assertTrue(replacement.get().holds(config.directory()));
				assertArrayEquals(original, functionsBytes(config));
			}
			finally {
				if (replacement.get() != null) {
					replacement.get().close();
				}
			}
		}
	}

	@Test
	void olderProviderCannotRenameTheConfiguredEndpointDuringAddOrRebuild() throws Exception {
		try (FakeEmbeddingServer old = publishedServer(); FakeEmbeddingServer next = publishedServer()) {
			var config = newDatabase(tmp.resolve("db"), old);
			var store = LocalEmbeddingBsimStore.open(config);
			var oldProvider = provider(old, "old-alias");
			store.addFunctions(List.of(fn("stored")), oldProvider, TaskMonitor.DUMMY);
			next.modelsListed(List.of("new-alias"));
			EmbeddingDatabaseConfigService.configure(config.directory(), next.address(), "new-alias", null,
				IdentityConsent.DENY);
			store.addFunctions(List.of(fn("another")), oldProvider, TaskMonitor.DUMMY);
			String afterAdd = properties(config).getProperty("modelId");
			VectorRebuilder.rebuild(config, oldProvider, IdentityConsent.DENY, TaskMonitor.DUMMY);
			assertEquals("new-alias", afterAdd);
			assertEquals("new-alias", properties(config).getProperty("modelId"));
			assertTrue(properties(config).getProperty("serverAddress").startsWith(next.address()));
		}
	}

	@Test
	void verifiedAliasIsSavedForUnscannedLegacyWithoutRecordingIdentityOrScanning() throws Exception {
		try (FakeEmbeddingServer next = publishedServer()) {
			var config = legacyConfig(LegacyDatabaseFixture.clean(tmp.resolve("db")), next);
			byte[] rows = functionsBytes(config);
			next.modelsListed(List.of("new-alias"));
			EmbeddingDatabaseConfigService.configure(config.directory(), next.address(), "new-alias", null,
				IdentityConsent.DENY);
			var fresh = EmbeddingDatabaseConfigService.open(config.directory(), null, null, null);
			assertEquals("new-alias", fresh.modelId());
			assertTrue(fresh.serverAddress().startsWith(next.address()));
			assertEquals(DatabaseIdentity.Kind.LEGACY_UNSCANNED,
				DatabaseIdentityFile.read(config.directory()).kind());
			assertArrayEquals(rows, functionsBytes(config));
		}
	}

	@Test
	void scanningReportReturnsWarningWhenTheScanCannotBeCached() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			var config = legacyConfig(LegacyDatabaseFixture.clean(tmp.resolve("db")), server);
			byte[] before = propertiesBytes(config);
			var held = new AtomicReference<DatabaseWriteLock>();
			var monitor = new TaskMonitorAdapter(true) {
				@Override
				public void setMessage(String message) {
					if (message.equals("Checking stored functions")) {
						held.set(assertDoesNotThrow(() -> DatabaseWriteLock.acquire(config.directory(), "configure")));
					}
				}
			};
			try {
				var report = IdentityGuard.report(config, monitor);
				assertEquals(Severity.WARNING, report.lastServerDecision().orElseThrow().severity());
				assertTrue(report.lastServerVerdict().isEmpty());
				assertArrayEquals(before, propertiesBytes(config));
			}
			finally {
				if (held.get() != null) {
					held.get().close();
				}
			}
		}
	}

	@Test
	void rebuildCompletedDuringEmbeddingRejectsTheOldBatch() throws Exception {
		try (FakeEmbeddingServer old = publishedServer();
				FakeEmbeddingServer replacement = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), old);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			BsimLikeFunction first = fn("first");
			store.addFunctions(List.of(first), provider(old), TaskMonitor.DUMMY, IdentityConsent.DENY);
			old.embeddingsReply((auth, request) -> {
				assertDoesNotThrow(() -> VectorRebuilder.rebuild(config, provider(replacement),
					IdentityConsent.ALLOW, TaskMonitor.DUMMY));
				return null;
			});

			assertThrows(IdentityRefusedException.class, () -> store.addFunctions(List.of(fn("stale")),
				provider(old), TaskMonitor.DUMMY, IdentityConsent.DENY));
			assertEquals(List.of(first.stableId()), store.listFunctions().stream()
				.map(BsimLikeFunction::stableId).toList());
			assertEquals(DatabaseIdentity.Kind.CUSTOM, DatabaseIdentityFile.read(config.directory()).kind());
		}
	}

	@Test
	void twoFirstCustomAddsCannotBothCommit() throws Exception {
		try (FakeEmbeddingServer first = serverAnswering(CUSTOM_SEED);
				FakeEmbeddingServer competing = serverAnswering(OTHER_SEED)) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), first);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			BsimLikeFunction winner = fn("winner");
			IdentityConsent overlap = question -> {
				assertEquals(1, assertDoesNotThrow(() -> store.addFunctions(List.of(winner),
					provider(competing), TaskMonitor.DUMMY, IdentityConsent.ALLOW)));
				return true;
			};
			assertThrows(IdentityRefusedException.class, () -> store.addFunctions(List.of(fn("stale")),
				provider(first), TaskMonitor.DUMMY, overlap));
			assertEquals(List.of(winner.stableId()), store.listFunctions().stream()
				.map(BsimLikeFunction::stableId).toList());
			assertTrue(IdentityGuard.beforeAdd(config, provider(competing), IdentityConsent.DENY,
				TaskMonitor.DUMMY).addAllowed());
		}
	}

	@Test
	void searchCannotRecordPublishedOverARebuildCompletedDuringItsProbe() throws Exception {
		try (FakeEmbeddingServer published = publishedServer();
				FakeEmbeddingServer replacement = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("db")), published);
			published.embeddingsReply((auth, request) -> {
				if (isProbeRequest(request)) {
					assertDoesNotThrow(() -> VectorRebuilder.rebuild(config, provider(replacement),
						IdentityConsent.ALLOW, TaskMonitor.DUMMY));
				}
				return null;
			});
			IdentityDecision result = IdentityGuard.verifyForSearch(config, provider(published),
				TaskMonitor.DUMMY);
			assertEquals(Severity.WARNING, result.severity());
			assertEquals(DatabaseIdentity.Kind.CUSTOM, DatabaseIdentityFile.read(config.directory()).kind());
		}
	}

	@Test
	void searchDoesNotPublishFromAnEndpointReplacedDuringItsProbe() throws Exception {
		try (FakeEmbeddingServer published = publishedServer();
				FakeEmbeddingServer replacement = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("db")), published);
			LocalEmbeddingBsimStore.create(config);
			published.embeddingsReply((auth, request) -> {
				if (isProbeRequest(request)) {
					assertDoesNotThrow(() -> LocalEmbeddingBsimStore.create(
						legacyConfig(config.directory(), replacement)));
				}
				return null;
			});
			var decision = IdentityGuard.verifyForSearch(config, provider(published), TaskMonitor.DUMMY);
			assertEquals(Severity.WARNING, decision.severity());
			assertNull(properties(config).getProperty("identity.kind"));
			assertEquals(replacement.address(), properties(config).getProperty("serverAddress"));
		}
	}

	@Test
	void readableLegacySearchWarnsWhenScanCacheOrIdentityCannotBeSaved() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			for (boolean cacheExists : List.of(false, true)) {
				EmbeddingDatabaseConfig config = legacyConfig(
					LegacyDatabaseFixture.clean(tmp.resolve("db-" + cacheExists)), server);
				if (cacheExists) {
					DatabaseIdentityFile.readScanning(config.directory(), TaskMonitor.DUMMY);
				}
				var store = LocalEmbeddingBsimStore.open(config);
				var query = List.of(fn("query"));
				assertTrue(store.query(query, provider(server), 3).totalmatch() > 0);
				byte[] before = propertiesBytes(config);
				assumeTrue(Files.getFileStore(config.directory()).supportsFileAttributeView("posix"));
				var permissions = Files.getPosixFilePermissions(config.directory());
				Files.setPosixFilePermissions(config.directory(), PosixFilePermissions.fromString("r-x------"));
				try {
					assumeFalse(Files.isWritable(config.directory()), "test must be able to deny directory writes");
					var check = IdentityGuard.checkForSearch(config, provider(server), TaskMonitor.DUMMY);
					IdentityDecision decision = check.decision();
					assertEquals(Severity.WARNING, decision.severity());
					assertTrue(decision.message().contains("could not be saved"), decision.message());
					var completed = IdentityGuard.reportAfterSearch(config, provider(server), check,
						IdentityGuard.searchSnapshot(config));
					assertEquals(decision, completed.lastServerDecision().orElseThrow());
					assertEquals(Optional.of(FingerprintResult.Verdict.PUBLISHED), completed.lastServerVerdict());
					assertTrue(store.query(query, provider(server), 3).totalmatch() > 0);
					assertArrayEquals(before, propertiesBytes(config));
				}
				finally {
					Files.setPosixFilePermissions(config.directory(), permissions);
				}
			}
		}
	}

	@Test
	void searchContinuesWhenARebuildTakesTheLockDuringItsProbe() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("db")), server);
			DatabaseIdentityFile.readScanning(config.directory(), TaskMonitor.DUMMY);
			var held = new AtomicReference<DatabaseWriteLock>();
			server.embeddingsReply((auth, request) -> {
				if (isProbeRequest(request)) {
					held.set(assertDoesNotThrow(() -> DatabaseWriteLock.acquire(config.directory(), "rebuild")));
				}
				return null;
			});
			try {
				var decision = IdentityGuard.verifyForSearch(config, provider(server), TaskMonitor.DUMMY);
				assertNotNull(held.get());
				assertEquals(Severity.WARNING, decision.severity());
				assertTrue(decision.message().contains("could not be saved"));
				assertNull(properties(config).getProperty("identity.kind"));
			}
			finally {
				if (held.get() != null) {
					held.get().close();
				}
			}
		}
	}

	@Test
	void headlessReconfigurePersistsTheVerifiedAliasForFreshOpen() throws Exception {
		try (FakeEmbeddingServer old = publishedServer(); FakeEmbeddingServer next = publishedServer()) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), old);
			LocalEmbeddingBsimStore.open(config).addFunctions(List.of(fn("first")), provider(old),
				TaskMonitor.DUMMY, IdentityConsent.DENY);
			next.modelsListed(List.of("new"));
			EmbeddingDatabaseConfigService.configure(config.directory(), next.address(), "new", null,
				IdentityConsent.DENY);
			EmbeddingDatabaseConfig fresh = EmbeddingDatabaseConfigService.open(config.directory(),
				null, null, null);
			assertEquals("new", fresh.modelId());
			assertTrue(fresh.serverAddress().startsWith(next.address()));
			assertEquals(1, LocalEmbeddingBsimStore.open(fresh).addFunctions(List.of(fn("next")),
				ModelServerEmbeddingProvider.fromConfig(fresh), TaskMonitor.DUMMY, IdentityConsent.DENY));
			assertTrue(next.embeddingRequests().stream()
				.allMatch(request -> "new".equals(request.get("model").getAsString())));
		}
	}

	@Test
	void firstAddOnPublishedServerRecordsPublishedIdentity() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			assertEquals(2, store.addFunctions(List.of(fn("a"), fn("b")), provider(server),
				TaskMonitor.DUMMY, IdentityConsent.DENY));
			Properties properties = properties(config);
			assertEquals("published", properties.getProperty("identity.kind"));
			assertEquals(P, properties.getProperty("identity.modelId"));
			assertEquals(InputRule.DEFAULT.label(), properties.getProperty("identity.inputRule"));
			assertEquals(LocalDate.now().toString(), properties.getProperty("identity.verifiedOn"));
		}
	}

	@Test
	void differentServerOnPublishedDatabaseIsRefusedAndNothingWritten() throws Exception {
		try (FakeEmbeddingServer published = publishedServer();
				FakeEmbeddingServer other = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), published);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			store.addFunctions(List.of(fn("a")), provider(published), TaskMonitor.DUMMY,
				IdentityConsent.DENY);
			byte[] before = functionsBytes(config);
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> store.addFunctions(List.of(fn("b")), provider(other), TaskMonitor.DUMMY,
					IdentityConsent.ALLOW));
			assertTrue(e.getMessage().contains(P), e.getMessage());
			assertTrue(e.getMessage().contains(other.address()), e.getMessage());
			assertFalse(e.decision().addAllowed());
			assertArrayEquals(before, functionsBytes(config));
			assertTrue(other.embeddingRequests().stream().allMatch(this::isProbeRequest),
				"only the probe reached the other server");
		}
	}

	@Test
	void newDatabaseWithDifferentServerNeedsConsent() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			List<String> asked = new ArrayList<>();
			assertThrows(IdentityRefusedException.class,
				() -> store.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
					recording(asked, false)));
			assertEquals(List.of("This server is not " + P + ". Create a custom-model database?"),
				asked);
			assertTrue(store.listFunctions().isEmpty());
			assertNull(properties(config).getProperty("identity.kind"));

			assertEquals(1, store.addFunctions(List.of(fn("a")), provider(server),
				TaskMonitor.DUMMY, IdentityConsent.ALLOW));
			Properties properties = properties(config);
			assertEquals("custom", properties.getProperty("identity.kind"));
			assertEquals(Integer.toString(PROBES), properties.getProperty("identity.probeCount"));
			assertEquals(PROBES, properties.stringPropertyNames()
					.stream()
					.filter(name -> name.startsWith("identity.probe."))
					.count());
		}
	}

	@Test
	void consentQuestionCarriesTheServerContextWarning() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			server.contextSize(OptionalInt.of(8192));
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			List<String> asked = new ArrayList<>();
			assertThrows(IdentityRefusedException.class, () -> LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
						recording(asked, false)));
			assertEquals(1, asked.size());
			assertTrue(asked.get(0).contains("context of 8192 tokens"), asked.get(0));
		}
	}

	@Test
	void customDatabaseAcceptsItsOwnServerOnly() throws Exception {
		try (FakeEmbeddingServer own = serverAnswering(CUSTOM_SEED);
				FakeEmbeddingServer other = serverAnswering(OTHER_SEED)) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), own);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			store.addFunctions(List.of(fn("a")), provider(own), TaskMonitor.DUMMY,
				IdentityConsent.ALLOW);

			List<String> asked = new ArrayList<>();
			assertEquals(1, store.addFunctions(List.of(fn("b")), provider(own), TaskMonitor.DUMMY,
				recording(asked, false)));
			assertTrue(asked.isEmpty(), "its own server needs no consent: " + asked);

			byte[] before = functionsBytes(config);
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> store.addFunctions(List.of(fn("c")), provider(other), TaskMonitor.DUMMY,
					IdentityConsent.ALLOW));
			assertTrue(e.getMessage().contains("custom model"), e.getMessage());
			assertArrayEquals(before, functionsBytes(config));
		}
	}

	@Test
	void cleanLegacyDatabaseRecordsPublishedOnFirstAddThenAdds() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("db")), server);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			assertEquals(1, store.addFunctions(List.of(fn("a")), provider(server),
				TaskMonitor.DUMMY, IdentityConsent.DENY));
			assertEquals(4, store.listFunctions().size());
			Properties properties = properties(config);
			assertEquals("published", properties.getProperty("identity.kind"));
			String scannedSize = properties.getProperty("legacy.scan.functionsSize");
			assertNotNull(scannedSize);

			assertEquals(1, store.addFunctions(List.of(fn("b")), provider(server),
				TaskMonitor.DUMMY, IdentityConsent.DENY));
			assertEquals(scannedSize, properties(config).getProperty("legacy.scan.functionsSize"),
				"the second add scans nothing more");

			// The decision of that first add says what was recorded.
			EmbeddingDatabaseConfig copy = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("copy")), server);
			IdentityDecision decision = IdentityGuard.beforeAdd(copy, provider(server),
				IdentityConsent.DENY, TaskMonitor.DUMMY);
			assertTrue(decision.message().endsWith(RECORDED_PUBLISHED), decision.message());
			assertEquals("published", properties(copy).getProperty("identity.kind"));
		}
	}

	@Test
	void cleanLegacyDatabaseWithDifferentServerAsksTheLegacyQuestion() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("db")), server);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			byte[] before = functionsBytes(config);
			List<String> asked = new ArrayList<>();
			assertThrows(IdentityRefusedException.class,
				() -> store.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
					recording(asked, false)));
			assertEquals(List.of("This database has no recorded model, and " +
				IdentityGuard.describe(provider(server)) + " is not " + P + ". Record this " +
				"server's model as the database's custom model? Choose this only if the same " +
				"model built the database."), asked);
			assertArrayEquals(before, functionsBytes(config));
			assertNull(properties(config).getProperty("identity.kind"));

			IdentityDecision decision = IdentityGuard.beforeAdd(config, provider(server),
				IdentityConsent.ALLOW, TaskMonitor.DUMMY);
			assertTrue(decision.message()
					.endsWith("Recorded this server's model as this database's custom model."),
				decision.message());
			assertEquals(1, store.addFunctions(List.of(fn("a")), provider(server),
				TaskMonitor.DUMMY, IdentityConsent.DENY));
			assertEquals(4, store.listFunctions().size());
			Properties properties = properties(config);
			assertEquals("custom", properties.getProperty("identity.kind"));
			assertEquals(Integer.toString(PROBES), properties.getProperty("identity.probeCount"));
		}
	}

	@Test
	void verifyForSearchRecordsPublishedOnACleanLegacyDatabase() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("db")), server);
			IdentityDecision decision =
				IdentityGuard.verifyForSearch(config, provider(server), TaskMonitor.DUMMY);
			assertTrue(decision.message().endsWith(RECORDED_PUBLISHED), decision.message());
			assertEquals("published", properties(config).getProperty("identity.kind"));

			EmbeddingDatabaseConfig other = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("other")), server);
			byte[] propertiesBefore = propertiesBytes(other);
			byte[] functionsBefore = functionsBytes(other);
			IdentityDecision readOnly = IdentityGuard.forSearch(other, provider(server));
			assertEquals(Severity.NOTE, readOnly.severity());
			assertArrayEquals(propertiesBefore, propertiesBytes(other));
			assertArrayEquals(functionsBefore, functionsBytes(other));
		}
	}

	@Test
	void verifyForSearchNeverAsksAndLeavesADifferentServerUnrecorded() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("db")), server);
			IdentityDecision decision =
				IdentityGuard.verifyForSearch(config, provider(server), TaskMonitor.DUMMY);
			assertEquals(Severity.NOTE, decision.severity());
			assertNull(properties(config).getProperty("identity.kind"));
		}
	}

	@Test
	void differingLegacyDatabaseRefusesAddWithTheCount() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.withDiffering(tmp.resolve("db")), server);
			byte[] before = functionsBytes(config);
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> LocalEmbeddingBsimStore.open(config)
						.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
							IdentityConsent.ALLOW));
			assertTrue(e.getMessage().contains("3 of 6"), e.getMessage());
			assertArrayEquals(before, functionsBytes(config));
		}
	}

	@Test
	void readOnlyReportNeverScans() throws Exception {
		EmbeddingDatabaseConfig config = new EmbeddingDatabaseConfig(
			LegacyDatabaseFixture.clean(tmp.resolve("db")), LegacyDatabaseFixture.SERVER_ADDRESS,
			MODEL, DIM);
		byte[] before = propertiesBytes(config);
		IdentityReport report = IdentityGuard.report(config);
		assertEquals(DatabaseIdentity.Kind.LEGACY_UNSCANNED, report.database().kind());
		assertTrue(report.lastServerDecision().isEmpty());
		assertArrayEquals(before, propertiesBytes(config));
		assertTrue(properties(config).stringPropertyNames()
				.stream()
				.noneMatch(name -> name.startsWith("legacy.scan.")));

		IdentityReport scanned = IdentityGuard.report(config, TaskMonitor.DUMMY);
		assertEquals(DatabaseIdentity.Kind.LEGACY_CLEAN, scanned.database().kind());
	}

	@Test
	void checkFailureRefusesAddButSearchStillRuns() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			server.embeddingsReply((auth, request) -> isProbeRequest(request)
					? new Reply(503, "{\"error\":{\"message\":\"loading\"}}")
					: null);
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			ModelServerEmbeddingProvider provider = provider(server);
			EmbeddingProvider unchecked = (f, purpose) -> provider.embed(f, purpose);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			store.addFunctions(List.of(fn("a"), fn("b")), unchecked);
			DatabaseIdentityFile.write(config.directory(),
				DatabaseIdentity.published(P, InputRule.DEFAULT, 0.995, LocalDate.now()));

			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> store.addFunctions(List.of(fn("c")), provider, TaskMonitor.DUMMY,
					IdentityConsent.ALLOW));
			assertTrue(e.getMessage().startsWith("Could not verify the model of"),
				e.getMessage());
			BsimLikeResponse response = store.query(List.of(fn("q")), provider, 5);
			assertEquals(1, response.result().size());
			assertEquals(Severity.WARNING, IdentityGuard.forSearch(config, provider).severity());
			assertEquals(2, store.listFunctions().size());
		}
	}

	@Test
	void addWithoutAManifestIsRefusedWithTheTableCopy() throws Exception {
		System.clearProperty(FingerprintManifest.MANIFEST_PROPERTY);
		FingerprintManifest.resetShippedForTests();
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> LocalEmbeddingBsimStore.open(config)
						.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
							IdentityConsent.ALLOW));
			assertTrue(e.getMessage().contains("no usable fingerprint manifest"), e.getMessage());
			assertTrue(server.embeddingRequests().isEmpty(), "nothing was sent");
		}
	}

	@Test
	void aliasNameIsAcceptedAndStoredNameUpdated() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
						IdentityConsent.DENY);

			EmbeddingDatabaseConfig alias = new EmbeddingDatabaseConfig(config.directory(),
				server.address(), "ollama-tag", DIM);
			ModelServerEmbeddingProvider aliasProvider = provider(server, "ollama-tag");
			IdentityDecision decision = IdentityGuard.beforeAdd(alias, aliasProvider,
				IdentityConsent.DENY, TaskMonitor.DUMMY);
			assertTrue(decision.message()
					.endsWith("The server lists this model as 'ollama-tag' (was '" + MODEL +
						"'); the stored name was updated."),
				decision.message());
			assertEquals("ollama-tag", properties(config).getProperty("modelId"));
			assertEquals(1, LocalEmbeddingBsimStore.open(alias)
					.addFunctions(List.of(fn("b")), aliasProvider, TaskMonitor.DUMMY,
						IdentityConsent.DENY));
		}
	}

	@Test
	void openNoLongerRefusesADifferentModelName() throws Exception {
		Path dir = tmp.resolve("db");
		LocalEmbeddingBsimStore
				.create(new EmbeddingDatabaseConfig(dir, "http://127.0.0.1:9", "model-a", DIM));
		assertNotNull(LocalEmbeddingBsimStore
				.open(new EmbeddingDatabaseConfig(dir, "http://127.0.0.1:9", "model-b", DIM)));
		assertEquals("model-a", LocalEmbeddingBsimStore.readConfig(dir).getProperty("modelId"));
	}

	@Test
	void addAndRemoveAreRefusedWhileTheRebuildLockExists() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			ModelServerEmbeddingProvider provider = provider(server);
			EmbeddingProvider unchecked = (f, purpose) -> provider.embed(f, purpose);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			store.addFunctions(List.of(fn("a")), unchecked);
			EmbeddingDataSource source = store.listDataSources(TaskMonitor.DUMMY).get(0);
			byte[] propertiesBefore = propertiesBytes(config);

			Path lockFile;
			try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(config.directory(), "rebuild")) {
				lockFile = DatabaseWriteLock.held(config.directory()).orElseThrow();
				String refusal = DatabaseWriteLock.refusalMessage(lockFile);
				assertEquals("A database write is in progress (" + lockFile + ")." +
					" Make sure no EBSim process is using the database, then delete the lock file.", refusal);
				assertTrue(Files.readString(lockFile).startsWith("rebuild started "));

				assertEquals(refusal, assertThrows(IOException.class,
					() -> store.addFunctions(List.of(fn("b")), unchecked)).getMessage());
				assertEquals(refusal, assertThrows(IOException.class,
					() -> store.addFunctions(List.of(fn("b")), provider, TaskMonitor.DUMMY,
						IdentityConsent.ALLOW)).getMessage());
				assertEquals(refusal, assertThrows(IOException.class,
					() -> store.removeDataSource(source, TaskMonitor.DUMMY)).getMessage());
				assertEquals(refusal, assertThrows(IOException.class,
					() -> DatabaseIdentityFile.write(config.directory(), DatabaseIdentity
							.published(P, InputRule.DEFAULT, 0.995, LocalDate.now())))
							.getMessage());
				assertEquals(refusal, assertThrows(IOException.class,
					() -> DatabaseWriteLock.acquire(config.directory(), "re-embed")).getMessage());
				assertArrayEquals(propertiesBefore, propertiesBytes(config));

				// The holder may still record the identity it rebuilt.
				DatabaseIdentityFile.write(config.directory(),
					DatabaseIdentity.published(P, InputRule.DEFAULT, 0.995, LocalDate.now()),
					lock);
				assertEquals("published", properties(config).getProperty("identity.kind"));
			}
			assertFalse(Files.exists(lockFile));
			assertEquals(1, store.addFunctions(List.of(fn("b")), unchecked));
		}
	}

	@Test
	void checkRunsOncePerSessionNotPerBatch() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			List<BsimLikeFunction> functions = new ArrayList<>();
			for (int i = 0; i < 200; i++) {
				functions.add(fn("f" + i));
			}
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			assertEquals(200, store.addFunctions(functions, provider(server), TaskMonitor.DUMMY,
				IdentityConsent.DENY));
			assertEquals(1, probeRequests(server));
			store.addFunctions(List.of(fn("more")), provider(server), TaskMonitor.DUMMY,
				IdentityConsent.DENY);
			assertEquals(1, probeRequests(server));
		}
	}

	@Test
	void failedEmbeddingForgetsTheCheck() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			ModelServerEmbeddingProvider provider = provider(server);
			store.addFunctions(List.of(fn("a")), provider, TaskMonitor.DUMMY,
				IdentityConsent.DENY);
			assertEquals(1, probeRequests(server));

			server.embeddingsReply((auth, request) -> isProbeRequest(request) ? null
					: new Reply(400, "{\"error\":{\"message\":\"rejected\"}}"));
			IllegalStateException e = assertThrows(IllegalStateException.class,
				() -> store.addFunctions(List.of(fn("b")), provider, TaskMonitor.DUMMY,
					IdentityConsent.DENY));
			assertEquals("Embedding server request failed", e.getMessage());
			server.embeddingsReply(null);
			store.addFunctions(List.of(fn("b")), provider, TaskMonitor.DUMMY,
				IdentityConsent.DENY);
			assertEquals(2, probeRequests(server), "the failure made the next add check again");
		}
	}

	@Test
	void configureRefusedForDifferentServerCreatesNothing() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			Path refused = tmp.resolve("refused");
			IdentityRefusedException refusal = assertThrows(IdentityRefusedException.class,
				() -> EmbeddingDatabaseConfigService.configure(refused, server.address(), "",
					null, IdentityConsent.DENY));
			assertEquals("The server at " + server.address() + " is not " + P + ".",
				refusal.customModelMismatch());
			assertFalse(Files.exists(refused.resolve(LocalEmbeddingBsimStore.CONFIG_FILE_NAME)));
			assertFalse(Files.exists(refused));

			Path accepted = tmp.resolve("accepted");
			EmbeddingDatabaseConfig config = EmbeddingDatabaseConfigService.configure(accepted,
				server.address(), "", null, IdentityConsent.ALLOW);
			assertEquals("custom", properties(config).getProperty("identity.kind"));
			int probes = probeRequests(server);
			IdentityReport report = IdentityGuard.report(config);
			assertEquals(FingerprintResult.Verdict.DATABASE_CUSTOM,
				report.lastServerVerdict().orElseThrow());
			assertFalse(report.lastServerDecision().orElseThrow().needsCustomConsent());
			assertEquals(probes, probeRequests(server));
		}
	}

	@Test
	void configureOnPublishedServerRecordsNothingYet() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = EmbeddingDatabaseConfigService.configure(
				tmp.resolve("db"), server.address(), "", null, IdentityConsent.DENY);
			assertNull(properties(config).getProperty("identity.kind"));
		}
	}

	@Test
	void configureFailsWhenTheCheckFails() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			server.embeddingsReply((auth, request) -> isProbeRequest(request)
					? new Reply(503, "{\"error\":{\"message\":\"loading\"}}")
					: null);
			Path dir = tmp.resolve("db");
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> EmbeddingDatabaseConfigService.configure(dir, server.address(), "", null,
					IdentityConsent.ALLOW));
			assertTrue(e.getMessage().startsWith("Could not verify"), e.getMessage());
			assertFalse(Files.exists(dir));
		}
	}

	@Test
	void customVectorsOfAnotherDimensionAreRefusedBeforeAsking() throws Exception {
		float[][] wide = SyntheticManifest.vectors(OTHER_SEED, PROBES, 16);
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(byProbe(wide));
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			List<String> asked = new ArrayList<>();
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> IdentityGuard.beforeAdd(config, provider(server), recording(asked, true),
					TaskMonitor.DUMMY));
			assertTrue(asked.isEmpty(), "nothing to ask: " + asked);
			assertTrue(e.getMessage().contains("16 dimensions"), e.getMessage());
			assertNull(properties(config).getProperty("identity.kind"));
		}
	}

	@Test
	void reportNeedsNoNetwork() throws Exception {
		EmbeddingDatabaseConfig config;
		try (FakeEmbeddingServer server = publishedServer()) {
			config = newDatabase(tmp.resolve("db"), server);
			LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
						IdentityConsent.DENY);
		}
		Files.writeString(config.directory().resolve(LocalEmbeddingBsimStore.BACKUP_FILE_NAME),
			"");
		DatabaseIdentityFile.markReembedOffered(config.directory(), LocalDate.now());
		IdentityReport report = IdentityGuard.report(config);
		assertEquals(DatabaseIdentity.Kind.PUBLISHED, report.database().kind());
		assertTrue(report.lastServerDecision().orElseThrow().addAllowed());
		assertTrue(report.backupPresent());
		assertTrue(report.reembedOffered());
		assertTrue(report.lockFile().isEmpty());
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(config.directory(), "rebuild")) {
			assertEquals(DatabaseWriteLock.held(config.directory()),
				IdentityGuard.report(config, TaskMonitor.DUMMY).lockFile());
		}
	}

	@Test
	void forSearchNeverWritesAndSkipsOtherProviders() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("db")), server);
			byte[] before = propertiesBytes(config);
			IdentityDecision decision = IdentityGuard.forSearch(config, provider(server));
			assertEquals(Severity.NOTE, decision.severity());
			assertArrayEquals(before, propertiesBytes(config));
			EmbeddingProvider other = (f, purpose) -> provider(server).embed(f, purpose);
			assertEquals(Severity.OK, IdentityGuard.forSearch(config, other).severity());
		}
	}

	@Test
	void searchServicesCheckTheServerFirstAndNeverWrite() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = legacyConfig(
				LegacyDatabaseFixture.clean(tmp.resolve("db")), server);
			byte[] propertiesBefore = propertiesBytes(config);
			byte[] functionsBefore = functionsBytes(config);

			assertThrows(ProgramUsed.class, () -> new ProgramEmbeddingService().searchProgram(
				unusableProgram(), config, "all", "", 5, "all", TaskMonitor.DUMMY));
			assertTrue(IdentityGuard.report(config).lastServerDecision().isPresent(),
				"searchProgram checked the server");

			assertArrayEquals(propertiesBefore, propertiesBytes(config));
			assertArrayEquals(functionsBefore, functionsBytes(config));
		}
	}

	@Test
	void planRenamesNeedsNoServerBeforeItHasSomethingToSearch() throws Exception {
		// No model name, so building the provider would ask a server that is not there.
		EmbeddingDatabaseConfig config = new EmbeddingDatabaseConfig(
			LegacyDatabaseFixture.clean(tmp.resolve("db")), "http://127.0.0.1:1", "", DIM);
		assertThrows(ProgramUsed.class, () -> new StoredMatchNameService().planRenames(
			unusableProgram(), config, SourceMatchNameOptions.defaults(), TaskMonitor.DUMMY));
	}

	@Test
	void ingestProgramRefusesBeforeDecompiling() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> new ProgramEmbeddingService().ingestProgram(unusableProgram(), config, 0,
					IdentityConsent.DENY, TaskMonitor.DUMMY));
			assertTrue(e.getMessage().contains("not " + P), e.getMessage());
		}
	}

	@Test
	void repoIngestRefusesBeforeFetchingOrParsing() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			RepoFetcher fetcher = (url, cache, monitor) -> {
				throw new AssertionError("fetched before the identity check");
			};
			assertThrows(IdentityRefusedException.class,
				() -> new SourceRepoIngestService(provider(server), fetcher).ingest(
					new RepoIngestRequest(config,
						RepoIngestSource.github("https://github.com/example/repo")),
					IdentityConsent.DENY, TaskMonitor.DUMMY));
			assertFalse(Files.exists(config.directory().resolve("source-cache")));
		}
	}

	@Test
	void repoIngestResultCarriesTheAddDecision() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
						IdentityConsent.DENY);
			Path source = Files.createDirectories(tmp.resolve("src"));
			Files.writeString(source.resolve("add.c"),
				"int add(int left, int right) {\n  int sum = left + right;\n  return sum;\n}\n");

			EmbeddingDatabaseConfig alias = new EmbeddingDatabaseConfig(config.directory(),
				server.address(), "ollama-tag", DIM);
			RepoFetcher unused = (url, cache, monitor) -> {
				throw new AssertionError("not a GitHub source");
			};
			RepoIngestResult result =
				new SourceRepoIngestService(provider(server, "ollama-tag"), unused).ingest(
					new RepoIngestRequest(alias, RepoIngestSource.local(source, "local/add")),
					IdentityConsent.DENY, TaskMonitor.DUMMY);
			assertEquals(1, result.ingestedFunctions());
			assertTrue(result.identity().addAllowed());
			assertTrue(result.identity()
					.message()
					.endsWith("The server lists this model as 'ollama-tag' (was '" + MODEL +
						"'); the stored name was updated."),
				result.identity().message());
		}
	}

	@Test
	void forSearchKeepsACheckFailureForThirtySeconds() throws Exception {
		AtomicLong now = new AtomicLong(1_000_000_000L);
		IdentityGuard.searchClock = now::get;
		try (FakeEmbeddingServer server = publishedServer()) {
			server.embeddingsReply((auth, request) -> isProbeRequest(request)
					? new Reply(503, "{\"error\":{\"message\":\"loading\"}}")
					: null);
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			assertEquals(Severity.WARNING,
				IdentityGuard.forSearch(config, provider(server)).severity());
			int asked = server.embeddingRequests().size();
			assertTrue(asked > 0);

			now.addAndGet(29_000_000_000L);
			IdentityDecision again = IdentityGuard.forSearch(config, provider(server));
			assertEquals(Severity.WARNING, again.severity());
			assertTrue(again.message().startsWith("Could not verify"), again.message());
			assertEquals(asked, server.embeddingRequests().size(), "no probe within 30 s");

			// An add never relies on it: it checks again.
			assertThrows(IdentityRefusedException.class, () -> IdentityGuard.beforeAdd(config,
				provider(server), IdentityConsent.DENY, TaskMonitor.DUMMY));
			int afterAdd = server.embeddingRequests().size();
			assertTrue(afterAdd > asked);

			now.addAndGet(2_000_000_000L);
			IdentityGuard.forSearch(config, provider(server));
			assertTrue(server.embeddingRequests().size() > afterAdd, "probed again after 30 s");
		}
	}

	@Test
	void forSearchWithAMonitorCanBeCancelled() throws Exception {
		CountDownLatch probeArrived = new CountDownLatch(1);
		CountDownLatch release = new CountDownLatch(1);
		try (FakeEmbeddingServer server = publishedServer()) {
			server.embeddingsReply((auth, request) -> {
				if (isProbeRequest(request)) {
					probeArrived.countDown();
					try {
						release.await(20, TimeUnit.SECONDS);
					}
					catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
				}
				return null;
			});
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			TaskMonitorAdapter monitor = new TaskMonitorAdapter(true);
			Thread canceller = new Thread(() -> {
				try {
					if (probeArrived.await(10, TimeUnit.SECONDS)) {
						monitor.cancel();
					}
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			});
			canceller.start();
			long start = System.nanoTime();
			try {
				assertThrows(CancelledException.class,
					() -> IdentityGuard.forSearch(config, provider(server), monitor));
				assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(10),
					"returned on cancel, not when the probe ended");
				joinCheckThreads();
				ModelServerEmbeddingProvider provider = provider(server);
				assertTrue(FingerprintChecker.lastResult(provider.serverAddress(),
					provider.modelId(), provider.keyIdentity()).isEmpty(),
					"a cancelled probe says nothing about the server");
			}
			finally {
				release.countDown();
				canceller.join();
			}
		}
	}

	@Test
	void cachedCheckAnswersWithoutWaitingOnTheMonitor() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			IdentityGuard.forSearch(config, provider(server));
			int asked = server.embeddingRequests().size();
			TaskMonitorAdapter cancelled = new TaskMonitorAdapter(true);
			cancelled.cancel();
			// A cache hit needs no request, so there is nothing to wait for or cancel.
			assertTrue(IdentityGuard.forSearch(config, provider(server), cancelled).addAllowed());
			assertEquals(asked, server.embeddingRequests().size());
		}
	}

	@Test
	void forgetClearsTheKeptSearchFailure() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			server.embeddingsReply((auth, request) -> isProbeRequest(request)
					? new Reply(503, "{\"error\":{\"message\":\"loading\"}}")
					: null);
			EmbeddingDatabaseConfig config = newDatabase(tmp.resolve("db"), server);
			IdentityGuard.forSearch(config, provider(server));
			int asked = server.embeddingRequests().size();
			FingerprintChecker.forget(provider(server));
			IdentityGuard.forSearch(config, provider(server));
			assertTrue(server.embeddingRequests().size() > asked,
				"after forget the next search asks the server again");
		}
	}

	@Test
	void dimensionGuardUsesTheStoredDimension() throws Exception {
		float[][] wide = SyntheticManifest.vectors(OTHER_SEED, PROBES, 16);
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(byProbe(wide));
			EmbeddingDatabaseConfig stored = newDatabase(tmp.resolve("db"), server);
			// A caller that skipped open: its config claims the server's dimension.
			EmbeddingDatabaseConfig claimed =
				new EmbeddingDatabaseConfig(stored.directory(), server.address(), MODEL, 16);
			List<String> asked = new ArrayList<>();
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> IdentityGuard.beforeAdd(claimed, new ModelServerEmbeddingProvider(
					server.address(), MODEL, 16, ServerAuth.none()), recording(asked, true),
					TaskMonitor.DUMMY));
			assertTrue(asked.isEmpty(), "nothing to ask: " + asked);
			assertTrue(e.getMessage().contains("this database has " + DIM), e.getMessage());
		}
	}

	@Test
	void lockHolderIsRecognizedByAnyPathToTheFolder() throws Exception {
		Path dir = Files.createDirectories(tmp.resolve("db"));
		Path link = Files.createSymbolicLink(tmp.resolve("link"), dir);
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(dir, "rebuild")) {
			assertTrue(lock.holds(dir));
			assertTrue(lock.holds(dir.resolve(".").resolve("..").resolve("db")));
			assertTrue(lock.holds(link));
			assertFalse(lock.holds(Files.createDirectories(tmp.resolve("other"))));
		}
	}

	@Test
	void lockIsPlacedInTheRealFolder() throws Exception {
		// x/link/.. is, on disk, the parent of link's target, not x.
		Path real = Files.createDirectories(tmp.resolve("real"));
		Path target = Files.createDirectories(real.resolve("target"));
		Path x = Files.createDirectories(tmp.resolve("x"));
		Files.createSymbolicLink(x.resolve("link"), target);
		Path viaLink = x.resolve("link").resolve("..");

		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(real, "rebuild")) {
			assertTrue(DatabaseWriteLock.held(viaLink).isPresent());
			assertTrue(DatabaseWriteLock.held(x).isEmpty());
			assertTrue(lock.holds(viaLink));
		}
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(viaLink, "rebuild")) {
			assertTrue(Files.exists(real.resolve(DatabaseWriteLock.FILE_NAME)));
			assertFalse(Files.exists(x.resolve(DatabaseWriteLock.FILE_NAME)));
			assertTrue(DatabaseWriteLock.held(real).isPresent());
		}
		assertTrue(DatabaseWriteLock.held(tmp.resolve("missing")).isEmpty());
	}

	@Test
	void describeLeavesOutUserInfo() {
		ModelServerEmbeddingProvider provider = new ModelServerEmbeddingProvider(
			"http://user:s3cret@127.0.0.1:9/v1", "m", DIM, ServerAuth.none());
		assertEquals("the server at http://127.0.0.1:9 (model m)",
			IdentityGuard.describe(provider));
	}

	// Helpers

	/** Waits for every fingerprint check thread a cancelled search left behind. */
	private static void joinCheckThreads() throws InterruptedException {
		for (Thread thread : Thread.getAllStackTraces().keySet()) {
			if (thread.getName().equals("EBSim fingerprint check")) {
				thread.join(10_000);
				assertFalse(thread.isAlive(), "the cancelled probe was interrupted");
			}
		}
	}

	/** Thrown by {@link #unusableProgram()} on any use. */
	private static final class ProgramUsed extends RuntimeException {
		private static final long serialVersionUID = 1L;
	}

	/** A program that fails on any use: proves a service decided before touching it. */
	private static Program unusableProgram() {
		return (Program) Proxy.newProxyInstance(Program.class.getClassLoader(),
			new Class<?>[] { Program.class }, (proxy, method, args) -> {
				throw new ProgramUsed();
			});
	}

	private FakeEmbeddingServer publishedServer() throws IOException {
		FakeEmbeddingServer server = FakeEmbeddingServer.start();
		server.vectorFor(byProbe(manifest.vectors()));
		return server;
	}

	/** A server whose probe vectors are seeded random unit vectors: a different model. */
	private FakeEmbeddingServer serverAnswering(long seed) throws IOException {
		FakeEmbeddingServer server = FakeEmbeddingServer.start();
		server.vectorFor(byProbe(SyntheticManifest.vectors(seed, PROBES, DIM)));
		return server;
	}

	/** {@code vectors} for the manifest's probes, a small vector from the hash for anything else. */
	private Function<String, float[]> byProbe(float[][] vectors) {
		Map<String, float[]> byProbe = new HashMap<>();
		for (int i = 0; i < vectors.length; i++) {
			byProbe.put(manifest.probes().get(i), vectors[i]);
		}
		return text -> {
			float[] vector = byProbe.get(text);
			return vector != null ? vector : hashVector(text);
		};
	}

	private static float[] hashVector(String text) {
		float[] vector = new float[DIM];
		int seed = text.hashCode();
		for (int i = 0; i < DIM; i++) {
			seed = seed * 1103515245 + 12345;
			vector[i] = ((seed >>> 8) & 0xFFFF) / 65535.0f + 0.01f;
		}
		return vector;
	}

	private boolean isProbeRequest(JsonObject request) {
		return !FakeEmbeddingServer.isTokenPrompt(request) &&
			inputs(request).equals(manifest.probes());
	}

	private int probeRequests(FakeEmbeddingServer server) {
		return (int) server.embeddingRequests().stream().filter(this::isProbeRequest).count();
	}

	private static ModelServerEmbeddingProvider provider(FakeEmbeddingServer server) {
		return provider(server, MODEL);
	}

	/** With the key the session would use for this server, as {@link IdentityGuard#report} does. */
	private static ModelServerEmbeddingProvider provider(FakeEmbeddingServer server,
			String modelId) {
		return new ModelServerEmbeddingProvider(server.address(), modelId, DIM, ServerAuth
				.forServer(ModelServerEmbeddingProvider.normalizeModelsUri(server.address())));
	}

	private static EmbeddingDatabaseConfig newDatabase(Path dir, FakeEmbeddingServer server)
			throws IOException {
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(dir, server.address(), MODEL, DIM);
		LocalEmbeddingBsimStore.create(config);
		return config;
	}

	private static EmbeddingDatabaseConfig legacyConfig(Path dir, FakeEmbeddingServer server) {
		return new EmbeddingDatabaseConfig(dir, server.address(), MODEL, DIM);
	}

	private static IdentityConsent recording(List<String> asked, boolean answer) {
		return question -> {
			asked.add(question);
			return answer;
		};
	}

	private static Properties properties(EmbeddingDatabaseConfig config) throws IOException {
		return LocalEmbeddingBsimStore.readConfig(config.directory());
	}

	private static byte[] propertiesBytes(EmbeddingDatabaseConfig config) throws IOException {
		return Files.readAllBytes(
			config.directory().resolve(LocalEmbeddingBsimStore.CONFIG_FILE_NAME));
	}

	private static byte[] functionsBytes(EmbeddingDatabaseConfig config) throws IOException {
		return Files.readAllBytes(
			config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME));
	}

	private static BsimLikeFunction fn(String name) {
		long address = NEXT_ADDRESS.getAndIncrement();
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "sample.exe",
			"x86:LE:64", "gcc", name + "_" + Long.toHexString(address), address,
			"int " + name + "(int x) { return x * " + address + "; }");
	}
}
