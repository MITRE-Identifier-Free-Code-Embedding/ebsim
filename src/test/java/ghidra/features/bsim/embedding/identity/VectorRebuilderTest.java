package ghidra.features.bsim.embedding.identity;

import static ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.inputs;
import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import com.google.gson.JsonObject;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.BsimLikeResponse;
import ghidra.features.bsim.embedding.core.BsimLikeSimilarityNote;
import ghidra.features.bsim.embedding.core.EmbeddingProvider;
import ghidra.features.bsim.embedding.core.EmbeddingPurpose;
import ghidra.features.bsim.embedding.core.EmbeddingVector;
import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.Reply;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.store.DatabaseWriteLock;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/**
 * {@link VectorRebuilder} and {@link LocalEmbeddingBsimStore#rebuildVectors}, on 1.3.x-format
 * databases ({@link LegacyDatabaseFixture}) against a fake server that answers the probes of a
 * synthetic 16-probe manifest and gives every other text a vector derived from its hash.
 */
class VectorRebuilderTest {

	private static final String P = SyntheticManifest.MODEL_ID;
	private static final int PROBES = FingerprintManifest.PUBLISHED_PROBE_COUNT;
	private static final int DIM = LegacyDatabaseFixture.DIMENSION;
	private static final String MODEL = LegacyDatabaseFixture.MODEL_ID;
	private static final long MANIFEST_SEED = 41;
	private static final long CUSTOM_SEED = 42;
	private static final String NOTHING_TO_REEMBED =
		"Nothing to re-embed: no stored function needs it.";
	private static final String CHANGED_MEANWHILE = "functions.tsv changed during the rebuild " +
		"(another EBSim process added or removed functions); nothing was replaced. Run Rebuild " +
		"vectors again.";

	/** The lines of {@link LegacyDatabaseFixture#withDiffering}, by index. */
	private static final int HEADER = 0;
	private static final int BLANK = 1;
	private static final int OLD_STYLE = 2;
	private static final int NBSP_TAIL = 6;
	private static final int IDEOGRAPHIC = 7;
	private static final int BROKEN = 8;

	/** What EBSim sends for each row of {@link LegacyDatabaseFixture#withDiffering}, by line. */
	private static final Map<Integer, String> SENT = Map.of(
		2, "int old_style(void) {}",
		3, "int second(void) {}",
		4, "int third(void) {}",
		5, "int fourth(void) {}",
		6, "int nbsp_tail(void) {}",
		7, "");

	private static final Set<Integer> DIFFERING = Set.of(OLD_STYLE, NBSP_TAIL, IDEOGRAPHIC);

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
		IdentityGuard.clearSearchFailuresForTests();
		System.clearProperty(FingerprintManifest.MANIFEST_PROPERTY);
		FingerprintManifest.resetShippedForTests();
		FingerprintChecker.clearCacheForTests();
	}

	@Test
	void onlyVectorsChange() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			List<String> before = lines(config);

			RebuildResult result = VectorRebuilder.rebuild(config, provider(server),
				IdentityConsent.DENY, TaskMonitor.DUMMY);

			assertEquals(RebuildScope.ALL_ROWS, result.scope());
			assertEquals(6, result.rows());
			assertEquals(6, result.reembedded());
			assertEquals(0, result.unchanged());
			assertEquals(0, result.cutInputs());
			List<String> after = lines(config);
			assertEquals(before.size(), after.size());
			for (int i = 0; i < before.size(); i++) {
				String sent = SENT.get(i);
				if (sent == null) {
					assertEquals(before.get(i), after.get(i), "line " + i);
					continue;
				}
				assertEquals(prefix(before.get(i)), prefix(after.get(i)), "line " + i);
				assertVector(expected(sent), after.get(i));
			}
			assertTrue(after.get(OLD_STYLE).startsWith("v1\t"));
			assertTrue(after.get(3).startsWith("v2\t"));
			assertTrue(after.get(4).startsWith("v3\t"));
			assertTrue(Files.readString(functions(config)).endsWith("\n"));
		}
	}

	@Test
	void malformedAndCommentLinesAreKeptVerbatim() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			List<String> before = lines(config);

			RebuildResult result = VectorRebuilder.rebuild(config, provider(server),
				IdentityConsent.DENY, TaskMonitor.DUMMY);

			assertEquals(3, result.keptVerbatim());
			List<String> after = lines(config);
			assertEquals(before.get(HEADER), after.get(HEADER));
			assertEquals("", after.get(BLANK));
			assertEquals(before.get(BROKEN), after.get(BROKEN));
		}
	}

	@Test
	void lineEndingsAndAMissingFinalLineBreakAreKept() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			String text = Files.readString(functions(config));
			String crlf = text.replace("\n", "\r\n");
			Files.writeString(functions(config), crlf.substring(0, crlf.length() - 2));

			VectorRebuilder.rebuild(config, provider(server), IdentityConsent.DENY,
				TaskMonitor.DUMMY);

			String after = Files.readString(functions(config));
			assertFalse(after.endsWith("\n"));
			assertEquals(8, after.split("\r\n", -1).length - 1, after);
			assertFalse(after.replace("\r\n", "").contains("\n"));
		}
	}

	@Test
	void reembedDifferingTouchesOnlyDifferingRows() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			List<String> before = lines(config);

			RebuildResult result = VectorRebuilder.reembedDiffering(config, provider(server),
				IdentityConsent.DENY, TaskMonitor.DUMMY);

			assertEquals(RebuildScope.DIFFERING_ROWS, result.scope());
			assertEquals(6, result.rows());
			assertEquals(3, result.reembedded());
			assertEquals(3, result.unchanged());
			assertEquals(3, result.keptVerbatim());
			assertEquals(List.of("int old_style(void) {}", "int nbsp_tail(void) {}", ""),
				rowInputs(server));
			List<String> after = lines(config);
			assertEquals(before.size(), after.size());
			for (int i = 0; i < before.size(); i++) {
				if (!DIFFERING.contains(i)) {
					assertEquals(before.get(i), after.get(i), "line " + i);
					continue;
				}
				assertEquals(prefix(before.get(i)), prefix(after.get(i)), "line " + i);
				assertNotEquals(before.get(i), after.get(i), "line " + i);
				assertVector(expected(SENT.get(i)), after.get(i));
			}
		}
	}

	@Test
	void differingRowThatTrimsToEmptyIsSentAsEmptyString() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			String before = lines(config).get(IDEOGRAPHIC);

			VectorRebuilder.reembedDiffering(config, provider(server), IdentityConsent.DENY,
				TaskMonitor.DUMMY);

			assertTrue(rowInputs(server).contains(""), rowInputs(server).toString());
			String after = lines(config).get(IDEOGRAPHIC);
			assertEquals(prefix(before), prefix(after));
			assertVector(expected(""), after);
		}
	}

	@Test
	void reembedDifferingRecordsIdentityAndAddsThenProceed() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			assertThrows(IdentityRefusedException.class,
				() -> store.addFunctions(List.of(fn("refused")), provider(server),
					TaskMonitor.DUMMY, IdentityConsent.DENY));
			byte[] before = functionsBytes(config);

			RebuildResult result = VectorRebuilder.reembedDiffering(config, provider(server),
				IdentityConsent.DENY, TaskMonitor.DUMMY);

			Properties properties = properties(config);
			assertEquals("published", properties.getProperty("identity.kind"));
			assertEquals(P, properties.getProperty("identity.modelId"));
			assertEquals(InputRule.DEFAULT.label(), properties.getProperty("identity.inputRule"));
			assertEquals(backup(config), result.backup());
			assertArrayEquals(before, Files.readAllBytes(backup(config)));
			assertEquals(DatabaseIdentity.Kind.PUBLISHED, result.recorded().kind());
			assertEquals(1, store.addFunctions(List.of(fn("a")), provider(server),
				TaskMonitor.DUMMY, IdentityConsent.DENY));
			assertEquals(7, store.listFunctions().size());
		}
	}

	@Test
	void partialEligibilityScanAndRewriteShareTheRebuildLock() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			TaskMonitorAdapter monitor = new TaskMonitorAdapter(true) {
				@Override
				public void setMessage(String message) {
					if (message.equals("Checking stored functions")) {
						assertTrue(DatabaseWriteLock.held(config.directory()).isPresent());
						assertThrows(IOException.class, () -> VectorRebuilder.rebuild(config,
							provider(server), IdentityConsent.DENY, TaskMonitor.DUMMY));
					}
				}
			};
			assertEquals(3, VectorRebuilder.reembedDiffering(config, provider(server),
				IdentityConsent.DENY, monitor).reembedded());
		}
	}

	@Test
	void reembedDifferingOnACleanOrRecordedDatabaseIsRefused() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig clean =
				config(LegacyDatabaseFixture.clean(tmp.resolve("clean")), server);
			byte[] cleanBefore = functionsBytes(clean);
			IOException e = assertThrows(IOException.class,
				() -> VectorRebuilder.reembedDiffering(clean, provider(server),
					IdentityConsent.ALLOW, TaskMonitor.DUMMY));
			assertEquals(NOTHING_TO_REEMBED, e.getMessage());
			assertArrayEquals(cleanBefore, functionsBytes(clean));
			assertUntouchedFolder(clean);

			EmbeddingDatabaseConfig published = config(tmp.resolve("published"), server);
			LocalEmbeddingBsimStore.create(published);
			LocalEmbeddingBsimStore.open(published)
					.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
						IdentityConsent.DENY);
			e = assertThrows(IOException.class,
				() -> VectorRebuilder.reembedDiffering(published, provider(server),
					IdentityConsent.ALLOW, TaskMonitor.DUMMY));
			assertEquals(NOTHING_TO_REEMBED, e.getMessage());
			assertUntouchedFolder(published);
		}
	}

	@Test
	void recordsPublishedIdentityAndRuleAndKeepsBackup() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			byte[] before = functionsBytes(config);

			RebuildResult result = VectorRebuilder.rebuild(config, provider(server),
				IdentityConsent.DENY, TaskMonitor.DUMMY);

			Properties properties = properties(config);
			assertEquals("published", properties.getProperty("identity.kind"));
			assertEquals(P, properties.getProperty("identity.modelId"));
			assertEquals(InputRule.DEFAULT.label(), properties.getProperty("identity.inputRule"));
			assertEquals(LocalDate.now().toString(), properties.getProperty("identity.verifiedOn"));
			assertEquals(DatabaseIdentity.published(P, InputRule.DEFAULT, manifest.threshold(),
				LocalDate.now()), result.recorded());
			assertEquals(backup(config), result.backup());
			assertArrayEquals(before, Files.readAllBytes(backup(config)));
			assertTrue(DatabaseWriteLock.held(config.directory()).isEmpty());
			assertEquals(Set.of(LocalEmbeddingBsimStore.CONFIG_FILE_NAME,
				LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME,
				LocalEmbeddingBsimStore.BACKUP_FILE_NAME), fileNames(config));

			LocalEmbeddingBsimStore.deleteBackup(config.directory());
			assertFalse(Files.exists(backup(config)));
			LocalEmbeddingBsimStore.deleteBackup(config.directory());
		}
	}

	@ParameterizedTest
	@EnumSource(RebuildScope.class)
	void cancelLeavesOriginalUntouchedAndRemovesLockAndTemp(RebuildScope scope) throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differingWithExtraRows(server, 70);
			byte[] before = functionsBytes(config);
			TaskMonitorAdapter monitor = new TaskMonitorAdapter(true);
			server.embeddingsReply((auth, request) -> {
				if (!isProbeRequest(request)) {
					monitor.cancel();
				}
				return null;
			});

			assertThrows(CancelledException.class, () -> run(scope, config, provider(server),
				IdentityConsent.DENY, monitor));

			assertEquals(64, rowInputs(server).size(),
				"cancel is noticed after the first batch of 64 rows");
			assertArrayEquals(before, functionsBytes(config));
			assertUntouchedFolder(config);
		}
	}

	@ParameterizedTest
	@EnumSource(RebuildScope.class)
	void serverFailureMidwayLeavesOriginalUntouched(RebuildScope scope) throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differingWithExtraRows(server, 70);
			byte[] before = functionsBytes(config);
			AtomicInteger rowRequests = new AtomicInteger();
			server.embeddingsReply((auth, request) -> {
				// The provider sends a batch of 64 rows as two requests of 32.
				if (isProbeRequest(request) || rowRequests.incrementAndGet() <= 2) {
					return null;
				}
				return new Reply(500, "{\"error\":{\"message\":\"server fell over\"}}");
			});

			IllegalStateException e = assertThrows(IllegalStateException.class,
				() -> run(scope, config, provider(server), IdentityConsent.DENY,
					TaskMonitor.DUMMY));
			assertEquals("Embedding server request failed", e.getMessage());

			assertTrue(rowRequests.get() >= 3, "the first batch was embedded, the second failed");
			assertArrayEquals(before, functionsBytes(config));
			assertUntouchedFolder(config);
			assertTrue(FingerprintChecker
					.lastResult(server.address(), MODEL, provider(server).keyIdentity())
					.isEmpty(), "a failed embedding call makes the next use check the server again");
		}
	}

	@ParameterizedTest
	@EnumSource(RebuildScope.class)
	void rebuildAbortsWhenFunctionsFileChangedMeanwhile(RebuildScope scope) throws Exception {
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(LegacyDatabaseFixture.withDiffering(tmp.resolve("db")),
				LegacyDatabaseFixture.SERVER_ADDRESS, MODEL, DIM);
		String appended = LegacyDatabaseFixture.v3Row("appended", 0x9000, "int appended(void) {}");
		byte[] before = functionsBytes(config);
		EmbeddingProvider appending = new HashProvider() {
			private boolean first = true;

			@Override
			public List<EmbeddingVector> embedAll(List<BsimLikeFunction> functions,
					EmbeddingPurpose purpose) {
				if (first) {
					first = false;
					try {
						LegacyDatabaseFixture.appendRow(config.directory(), appended);
					}
					catch (IOException e) {
						throw new IllegalStateException(e);
					}
				}
				return super.embedAll(functions, purpose);
			}
		};
		DatabaseIdentity toRecord =
			DatabaseIdentity.published(P, InputRule.DEFAULT, 0.995, LocalDate.now());

		IOException e = assertThrows(IOException.class,
			() -> LocalEmbeddingBsimStore.open(config)
					.rebuildVectors(appending, scope, toRecord, TaskMonitor.DUMMY));

		assertEquals(CHANGED_MEANWHILE, e.getMessage());
		String expected = new String(before, StandardCharsets.UTF_8) + appended + "\n";
		assertEquals(expected, Files.readString(functions(config)));
		assertUntouchedFolder(config);
	}

	@Test
	void storeRebuildWithAnyProviderReplacesVectors() throws Exception {
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(LegacyDatabaseFixture.withDiffering(tmp.resolve("db")),
				LegacyDatabaseFixture.SERVER_ADDRESS, MODEL, DIM);
		List<String> before = lines(config);
		DatabaseIdentity toRecord =
			DatabaseIdentity.published(P, InputRule.DEFAULT, 0.995, LocalDate.now());

		RebuildResult result = LocalEmbeddingBsimStore.open(config)
				.rebuildVectors(new HashProvider(), RebuildScope.ALL_ROWS, toRecord,
					TaskMonitor.DUMMY);

		assertEquals(6, result.reembedded());
		List<String> after = lines(config);
		for (int line : SENT.keySet()) {
			assertEquals(prefix(before.get(line)), prefix(after.get(line)));
		}
		assertTrue(DatabaseWriteLock.held(config.directory()).isEmpty());
		assertEquals("published", properties(config).getProperty("identity.kind"));
	}

	@Test
	void secondRebuildIsRefusedWhileLockHeld() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			byte[] before = functionsBytes(config);
			try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(config.directory(), "test")) {
				Path lockFile = DatabaseWriteLock.held(config.directory()).orElseThrow();
				for (RebuildScope scope : RebuildScope.values()) {
					IOException e = assertThrows(IOException.class, () -> run(scope, config,
						provider(server), IdentityConsent.ALLOW, TaskMonitor.DUMMY));
					assertEquals(DatabaseWriteLock.refusalMessage(lockFile), e.getMessage(),
						scope.name());
					assertTrue(Files.exists(lockFile), "the other holder's lock stays");
				}
				IOException e = assertThrows(IOException.class,
					() -> LocalEmbeddingBsimStore.deleteBackup(config.directory()));
				assertEquals(DatabaseWriteLock.refusalMessage(lockFile), e.getMessage());
			}
			assertArrayEquals(before, functionsBytes(config));
			assertNull(properties(config).getProperty("identity.kind"));
		}
	}

	@Test
	void checkFailedRefusesRebuild() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			server.embeddingsReply((auth, request) -> new Reply(503,
				"{\"error\":{\"message\":\"loading model\"}}"));
			EmbeddingDatabaseConfig config = differing(server);
			byte[] before = functionsBytes(config);
			for (RebuildScope scope : RebuildScope.values()) {
				IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
					() -> run(scope, config, provider(server), IdentityConsent.ALLOW,
						TaskMonitor.DUMMY));
				assertTrue(e.getMessage().startsWith("Could not verify the model of " +
					IdentityGuard.describe(provider(server))), e.getMessage());
				assertTrue(e.getMessage().contains("Nothing was re-embedded"), e.getMessage());
				assertFalse(e.decision().addAllowed());
				assertArrayEquals(before, functionsBytes(config));
				assertUntouchedFolder(config);
			}
		}
	}

	@Test
	void rebuildWithoutAManifestIsRefused() throws Exception {
		System.clearProperty(FingerprintManifest.MANIFEST_PROPERTY);
		FingerprintManifest.resetShippedForTests();
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			byte[] before = functionsBytes(config);
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> VectorRebuilder.rebuild(config, provider(server), IdentityConsent.ALLOW,
					TaskMonitor.DUMMY));
			assertTrue(e.getMessage().contains("no usable fingerprint manifest"), e.getMessage());
			assertTrue(server.embeddingRequests().isEmpty(), "nothing was sent");
			assertArrayEquals(before, functionsBytes(config));
			assertUntouchedFolder(config);
		}
	}

	@Test
	void searchWorksAfterRebuild() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			String second = stableId("second", 0x2000);
			// Build the index from the old vectors first, so the rebuild must invalidate it.
			store.queryStoredFunction(second, 5, (Predicate<BsimLikeFunction>) null,
				TaskMonitor.DUMMY);

			VectorRebuilder.rebuild(config, provider(server), IdentityConsent.DENY,
				TaskMonitor.DUMMY);

			BsimLikeResponse response = store.queryStoredFunction(second, 5,
				(Predicate<BsimLikeFunction>) null, TaskMonitor.DUMMY);
			List<BsimLikeSimilarityNote> notes = response.result().get(0).notes();
			assertFalse(notes.isEmpty());
			EmbeddingVector query = expected(SENT.get(3));
			for (BsimLikeSimilarityNote note : notes) {
				String body = note.function().body();
				String sent = InputRule.DEFAULT.trimInput(body);
				// Lucene's DOT_PRODUCT score of unit vectors: (1 + cosine) / 2.
				assertEquals((1 + query.cosineSimilarity(expected(sent))) / 2, note.similarity(),
					1e-4, note.function().functionName());
			}
		}
	}

	@Test
	void rebuildAcceptsInvalidAndForeignIdDatabases() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig invalid = differing(server, "invalid");
			appendProperties(invalid, "identity.kind=bogus\n");
			assertEquals(DatabaseIdentity.Kind.INVALID,
				DatabaseIdentityFile.read(invalid.directory()).kind());

			EmbeddingDatabaseConfig foreign = differing(server, "foreign");
			DatabaseIdentityFile.write(foreign.directory(), DatabaseIdentity
					.published("OTHER-MODEL-1B", InputRule.DEFAULT, 0.995, LocalDate.now()));

			for (EmbeddingDatabaseConfig config : List.of(invalid, foreign)) {
				assertThrows(IdentityRefusedException.class,
					() -> LocalEmbeddingBsimStore.open(config)
							.addFunctions(List.of(fn("refused")), provider(server),
								TaskMonitor.DUMMY, IdentityConsent.ALLOW));
				RebuildResult result = VectorRebuilder.rebuild(config, provider(server),
					IdentityConsent.DENY, TaskMonitor.DUMMY);
				assertEquals(6, result.reembedded());
				Properties properties = properties(config);
				assertEquals("published", properties.getProperty("identity.kind"));
				assertEquals(P, properties.getProperty("identity.modelId"));
				assertEquals(1, LocalEmbeddingBsimStore.open(config)
						.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
							IdentityConsent.DENY));
			}
		}
	}

	@Test
	void rebuildOnADifferentServerAsksItsQuestionAndRecordsCustom() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = differing(server);
			byte[] before = functionsBytes(config);
			List<String> asked = new ArrayList<>();
			assertThrows(IdentityRefusedException.class, () -> VectorRebuilder.rebuild(config,
				provider(server), recording(asked, false), TaskMonitor.DUMMY));
			String question = "This server is not " + P + ". Re-embed every stored function " +
				"with it and record it as this database's custom model?";
			assertEquals(List.of(question), asked);
			assertArrayEquals(before, functionsBytes(config));
			assertUntouchedFolder(config);

			asked.clear();
			RebuildResult result = VectorRebuilder.rebuild(config, provider(server),
				recording(asked, true), TaskMonitor.DUMMY);
			assertEquals(List.of(question), asked);
			assertEquals(DatabaseIdentity.Kind.CUSTOM, result.recorded().kind());
			assertEquals("custom", properties(config).getProperty("identity.kind"));
			assertEquals(1, LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(fn("a")), provider(server), TaskMonitor.DUMMY,
						IdentityConsent.DENY));
		}
	}

	@Test
	void reembedDifferingOnADifferentServerAsksTheLegacyQuestion() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = differing(server);
			List<String> asked = new ArrayList<>();
			RebuildResult result = VectorRebuilder.reembedDiffering(config, provider(server),
				recording(asked, true), TaskMonitor.DUMMY);
			assertEquals(List.of("This database has no recorded model, and " +
				IdentityGuard.describe(provider(server)) + " is not " + P + ". Record this " +
				"server's model as the database's custom model? Choose this only if the same " +
				"model built the database."), asked);
			assertEquals(3, result.reembedded());
			assertEquals("custom", properties(config).getProperty("identity.kind"));
		}
	}

	@Test
	void rebuildConsentQuestionCarriesTheServerContextWarning() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			server.contextSize(OptionalInt.of(8192));
			EmbeddingDatabaseConfig config = differing(server);
			for (RebuildScope scope : RebuildScope.values()) {
				List<String> asked = new ArrayList<>();
				assertThrows(IdentityRefusedException.class, () -> run(scope, config,
					provider(server), recording(asked, false), TaskMonitor.DUMMY));
				assertEquals(1, asked.size());
				assertTrue(asked.get(0).contains("context of 8192 tokens"), asked.get(0));
			}
		}
	}

	@Test
	void serverOfAnotherDimensionIsRefusedBeforeAnythingIsAsked() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			float[][] small = SyntheticManifest.vectors(CUSTOM_SEED, PROBES, DIM / 2);
			server.vectorFor(byProbe(small));
			EmbeddingDatabaseConfig config = differing(server);
			byte[] before = functionsBytes(config);
			List<String> asked = new ArrayList<>();
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> VectorRebuilder.rebuild(config, provider(server), recording(asked, true),
					TaskMonitor.DUMMY));
			assertTrue(e.getMessage().contains(DIM / 2 + " dimensions"), e.getMessage());
			assertTrue(asked.isEmpty(), asked.toString());
			assertArrayEquals(before, functionsBytes(config));
			assertUntouchedFolder(config);
		}
	}

	@Test
	void reembedDifferingFlushesAcrossALongRunOfUnchangedRows() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			String body = "int f(void) {" + " ".repeat(64 * 1024) + "}";
			for (int i = 0; i < 64; i++) {
				LegacyDatabaseFixture.appendRow(config.directory(),
					LegacyDatabaseFixture.v3Row("unchanged_" + i, 0x10000 + i, body));
			}
			LegacyDatabaseFixture.appendRow(config.directory(),
				LegacyDatabaseFixture.v3Row("last", 0x20000, "int last(void) {}\u00A0"));
			List<String> before = lines(config);

			RebuildResult result = VectorRebuilder.reembedDiffering(config, provider(server),
				IdentityConsent.DENY, TaskMonitor.DUMMY);

			List<List<String>> rowBatches = server.embeddingRequests()
					.stream()
					.filter(request -> !isProbeRequest(request))
					.map(FakeEmbeddingServer::inputs)
					.toList();
			assertEquals(List.of(List.of("int old_style(void) {}", "int nbsp_tail(void) {}", ""),
				List.of("int last(void) {}")), rowBatches);
			assertEquals(67, result.unchanged());
			assertEquals(4, result.reembedded());
			assertEquals(before.subList(9, 73), lines(config).subList(9, 73));
		}
	}

	@ParameterizedTest
	@EnumSource(RebuildScope.class)
	void publishedModelOfAnotherDimensionIsRefusedBeforeEmbeddingRows(RebuildScope scope)
			throws Exception {
		int serverDimension = DIM * 2;
		String json = SyntheticManifest.json(MANIFEST_SEED, PROBES, serverDimension, 0.995);
		manifest = FingerprintManifest.parse(json);
		Path file = SyntheticManifest.write(tmp.resolve("other-dimension"), json);
		FingerprintManifest.resetShippedForTests();
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, file.toString());
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			byte[] before = functionsBytes(config);
			List<String> asked = new ArrayList<>();
			IdentityRefusedException e = assertThrows(IdentityRefusedException.class,
				() -> run(scope, config, provider(server), recording(asked, true),
					TaskMonitor.DUMMY));
			assertTrue(e.getMessage().contains(serverDimension + " dimensions"), e.getMessage());
			assertTrue(e.getMessage().endsWith("Nothing was re-embedded."), e.getMessage());
			assertTrue(asked.isEmpty(), asked.toString());
			assertTrue(rowInputs(server).isEmpty(), "no stored rows should reach the server");
			assertArrayEquals(before, functionsBytes(config));
			assertUntouchedFolder(config);
		}
	}

	@Test
	void rebuildRecordsTheServersListedNameAndSaysSo() throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			LocalEmbeddingBsimStore.create(config);
			RebuildResult same = VectorRebuilder.rebuild(config, provider(server),
				IdentityConsent.DENY, TaskMonitor.DUMMY);
			assertNull(same.nameNote(), same.nameNote());
			assertEquals(MODEL, properties(config).getProperty("modelId"));

			RebuildResult renamed = VectorRebuilder.rebuild(config,
				provider(server, "ollama-tag"), IdentityConsent.DENY, TaskMonitor.DUMMY);
			assertEquals("The rebuild updated the stored model name from '" + MODEL +
				"' to 'ollama-tag'.", renamed.nameNote());
			Properties properties = properties(config);
			assertEquals("ollama-tag", properties.getProperty("modelId"));
			assertEquals("published", properties.getProperty("identity.kind"));
		}
	}

	@Test
	void reembedDifferingRecordsTheServersListedName() throws Exception {
		try (FakeEmbeddingServer server = serverAnswering(CUSTOM_SEED)) {
			EmbeddingDatabaseConfig config = differing(server);
			LocalEmbeddingBsimStore.create(config);
			RebuildResult result = VectorRebuilder.reembedDiffering(config,
				provider(server, "custom-embed"), IdentityConsent.ALLOW, TaskMonitor.DUMMY);
			assertEquals("The rebuild updated the stored model name from '" + MODEL +
				"' to 'custom-embed'.", result.nameNote());
			assertEquals("custom-embed", properties(config).getProperty("modelId"));
			assertEquals("custom", properties(config).getProperty("identity.kind"));
		}
	}

	@ParameterizedTest
	@EnumSource(RebuildScope.class)
	void lockIsHeldWhileRowsAreEmbedded(RebuildScope scope) throws Exception {
		try (FakeEmbeddingServer server = publishedServer()) {
			EmbeddingDatabaseConfig config = differing(server);
			List<String> seen = new ArrayList<>();
			server.embeddingsReply((auth, request) -> {
				if (isProbeRequest(request)) {
					return null;
				}
				seen.add("held=" + DatabaseWriteLock.held(config.directory()).isPresent());
				try {
					LocalEmbeddingBsimStore.open(config)
							.addFunctions(List.of(fn("during")), new HashProvider(),
								TaskMonitor.DUMMY, IdentityConsent.ALLOW);
					seen.add("added");
				}
				catch (IOException | CancelledException e) {
					seen.add(e.getMessage().startsWith("A database write is in progress")
							? "add refused"
							: "add failed: " + e.getMessage());
				}
				return null;
			});

			RebuildResult result =
				run(scope, config, provider(server), IdentityConsent.DENY, TaskMonitor.DUMMY);

			assertEquals(List.of("held=true", "add refused"), seen);
			assertEquals(6, result.rows());
			assertTrue(DatabaseWriteLock.held(config.directory()).isEmpty());
		}
	}

	// Helpers

	/** Runs the entry point for {@code scope}. */
	private static RebuildResult run(RebuildScope scope, EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, IdentityConsent consent, TaskMonitor monitor)
			throws IOException, CancelledException {
		return scope == RebuildScope.ALL_ROWS
				? VectorRebuilder.rebuild(config, provider, consent, monitor)
				: VectorRebuilder.reembedDiffering(config, provider, consent, monitor);
	}

	/** Gives every function a vector derived from the hash of what EBSim sends for it. */
	private static class HashProvider implements EmbeddingProvider {
		@Override
		public EmbeddingVector embed(BsimLikeFunction function, EmbeddingPurpose purpose) {
			return new EmbeddingVector(hashVector(InputRule.DEFAULT.trimInput(function.body())));
		}
	}

	private EmbeddingDatabaseConfig differing(FakeEmbeddingServer server) throws IOException {
		return differing(server, "db");
	}

	private EmbeddingDatabaseConfig differing(FakeEmbeddingServer server, String name)
			throws IOException {
		return config(LegacyDatabaseFixture.withDiffering(tmp.resolve(name)), server);
	}

	/**
	 * {@link LegacyDatabaseFixture#withDiffering} plus {@code extra} rows whose bodies end in
	 * U+00A0, so both scopes need more than one batch.
	 */
	private EmbeddingDatabaseConfig differingWithExtraRows(FakeEmbeddingServer server, int extra)
			throws IOException {
		EmbeddingDatabaseConfig config = differing(server);
		for (int i = 0; i < extra; i++) {
			String name = "extra_" + i;
			LegacyDatabaseFixture.appendRow(config.directory(), LegacyDatabaseFixture
					.v3Row(name, 0x100000 + i, "int " + name + "(void) {}\u00A0"));
		}
		return config;
	}

	private static EmbeddingDatabaseConfig config(Path dir, FakeEmbeddingServer server) {
		return new EmbeddingDatabaseConfig(dir, server.address(), MODEL, DIM);
	}

	private FakeEmbeddingServer publishedServer() throws IOException {
		FakeEmbeddingServer server = FakeEmbeddingServer.start();
		server.vectorFor(byProbe(manifest.vectors()));
		return server;
	}

	private FakeEmbeddingServer serverAnswering(long seed) throws IOException {
		FakeEmbeddingServer server = FakeEmbeddingServer.start();
		server.vectorFor(byProbe(SyntheticManifest.vectors(seed, PROBES, DIM)));
		return server;
	}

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

	/** The vector the store keeps for {@code sent}: the server's vector, normalized. */
	private static EmbeddingVector expected(String sent) {
		return new EmbeddingVector(hashVector(sent)).normalized();
	}

	private static void assertVector(EmbeddingVector expected, String line) {
		String[] values = line.substring(line.lastIndexOf('\t') + 1).split(",");
		float[] wanted = expected.copyValues();
		assertEquals(wanted.length, values.length, line);
		for (int i = 0; i < wanted.length; i++) {
			assertEquals(wanted[i], Float.parseFloat(values[i]), 1e-6f, line);
		}
	}

	private boolean isProbeRequest(JsonObject request) {
		return !FakeEmbeddingServer.isTokenPrompt(request) &&
			inputs(request).equals(manifest.probes());
	}

	/** Every text sent for a stored row (not a probe), in order. */
	private List<String> rowInputs(FakeEmbeddingServer server) {
		return server.embeddingRequests()
				.stream()
				.filter(r -> !isProbeRequest(r))
				.flatMap(r -> inputs(r).stream())
				.toList();
	}

	private static ModelServerEmbeddingProvider provider(FakeEmbeddingServer server) {
		return provider(server, MODEL);
	}

	private static ModelServerEmbeddingProvider provider(FakeEmbeddingServer server,
			String modelId) {
		return new ModelServerEmbeddingProvider(server.address(), modelId, DIM, ServerAuth
				.forServer(ModelServerEmbeddingProvider.normalizeModelsUri(server.address())));
	}

	private static IdentityConsent recording(List<String> asked, boolean answer) {
		return question -> {
			asked.add(question);
			return answer;
		};
	}

	/** No lock, temporary file or backup was left, and no identity was recorded. */
	private static void assertUntouchedFolder(EmbeddingDatabaseConfig config) throws IOException {
		assertEquals(Set.of(LocalEmbeddingBsimStore.CONFIG_FILE_NAME,
			LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME), fileNames(config));
		assertTrue(DatabaseWriteLock.held(config.directory()).isEmpty());
		String kind = properties(config).getProperty("identity.kind");
		assertTrue(kind == null || kind.equals("published") &&
			P.equals(properties(config).getProperty("identity.modelId")),
			"the identity is the one recorded before: " + kind);
	}

	/** The plain files in the database folder (the Lucene index folder left out). */
	private static Set<String> fileNames(EmbeddingDatabaseConfig config) throws IOException {
		try (Stream<Path> files = Files.list(config.directory())) {
			return files.filter(Files::isRegularFile)
					.map(path -> path.getFileName().toString())
					.collect(java.util.stream.Collectors.toCollection(TreeSet::new));
		}
	}

	private static void appendProperties(EmbeddingDatabaseConfig config, String text)
			throws IOException {
		Path file = config.directory().resolve(LocalEmbeddingBsimStore.CONFIG_FILE_NAME);
		Files.writeString(file, Files.readString(file) + text);
	}

	private static String prefix(String line) {
		return line.substring(0, line.lastIndexOf('\t') + 1);
	}

	private static List<String> lines(EmbeddingDatabaseConfig config) throws IOException {
		return Files.readAllLines(functions(config), StandardCharsets.UTF_8);
	}

	private static Path functions(EmbeddingDatabaseConfig config) {
		return config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
	}

	private static Path backup(EmbeddingDatabaseConfig config) {
		return config.directory().resolve(LocalEmbeddingBsimStore.BACKUP_FILE_NAME);
	}

	private static byte[] functionsBytes(EmbeddingDatabaseConfig config) throws IOException {
		return Files.readAllBytes(functions(config));
	}

	private static Properties properties(EmbeddingDatabaseConfig config) throws IOException {
		return LocalEmbeddingBsimStore.readConfig(config.directory());
	}

	private static String stableId(String functionName, long address) {
		return "0123456789abcdef0123456789abcdef:" + Long.toUnsignedString(address) + ":" +
			functionName;
	}

	private static final AtomicInteger NEXT_ADDRESS = new AtomicInteger(0x10000);

	private static BsimLikeFunction fn(String name) {
		long address = NEXT_ADDRESS.getAndIncrement();
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "sample.exe",
			"x86:LE:64", "gcc", name + "_" + Long.toHexString(address), address,
			"int " + name + "(int x) { return x * " + address + "; }");
	}
}
