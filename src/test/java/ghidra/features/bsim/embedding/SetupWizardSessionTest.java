package ghidra.features.bsim.embedding;

import static ghidra.features.bsim.embedding.SetupWizardSession.Step.*;
import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.OptionalInt;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.swing.JCheckBox;
import javax.swing.JPasswordField;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.SetupWizardSession.Route;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.VerifiedEngine;
import ghidra.features.bsim.embedding.engine.EngineConfig;
import ghidra.features.bsim.embedding.engine.EngineEndpoint;
import ghidra.features.bsim.embedding.engine.ManifestFile;
import ghidra.features.bsim.embedding.identity.DatabaseIdentity;
import ghidra.features.bsim.embedding.identity.DatabaseIdentityFile;
import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer;
import ghidra.features.bsim.embedding.identity.FingerprintChecker;
import ghidra.features.bsim.embedding.identity.FingerprintManifest;
import ghidra.features.bsim.embedding.identity.FingerprintResult;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.identity.IdentityConsent;
import ghidra.features.bsim.embedding.identity.IdentityRefusedException;
import ghidra.features.bsim.embedding.identity.InputRule;
import ghidra.features.bsim.embedding.model.EmbeddingServerMetadata;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.features.bsim.embedding.ui.ApiKeyStore;
import ghidra.features.bsim.embedding.ui.MemoryPreferences;
import ghidra.features.bsim.embedding.ui.ServerConnectionPanel;

class SetupWizardSessionTest {
	private static final String SERVER = "http://server.example";
	private static final String MODEL = "embed";
	private static final String PUBLISHED_ID = "BUSTA-IFCE-Qwen3-0.6B";
	private static final URI SERVER_URI = ModelServerEmbeddingProvider.normalizeModelsUri(SERVER);
	private static final String ROW = "retained function\t1,0\n";
	private static final List<String> PROBES = Collections.nCopies(16, "probe");
	private static final float[][] PUBLISHED_VECTORS = vectors(1, 0);
	private static final float[][] CUSTOM_VECTORS = vectors(0, 1);
	private static final FingerprintManifest MANIFEST =
		new FingerprintManifest(PUBLISHED_ID, 2, PROBES, PUBLISHED_VECTORS, 0.995);

	@TempDir Path root;
	private final MemoryPreferences preferences = new MemoryPreferences();
	private final ApiKeyStore auth = new ApiKeyStore(preferences);
	private final SetupWizardSession session = new SetupWizardSession();

	@Test
	void allRoutesUseTheSameFiveSteps() throws Exception {
		for (Route route : Route.values()) {
			var wizard = new SetupWizardSession();
			var visited = new ArrayList<SetupWizardSession.Step>();
			var checked = onEdt(() -> {
				visited.add(wizard.step());
				wizard.advanceToConnect(route);
				visited.add(wizard.step());
				long attempt = wizard.beginCheck();
				visited.add(wizard.step());
				assertTrue(route == Route.BUILTIN
					? wizard.acceptBuiltin(attempt, builtin())
					: wizard.acceptRemote(attempt, result(MANIFEST, Verdict.PUBLISHED), snapshot()));
				visited.add(wizard.step());
				assertTrue(wizard.canPrepare());
				return wizard.preparation();
			});
			var pending = checked.prepare(root.resolve(route.name()), IdentityConsent.DENY);
			onEdt(() -> {
				assertTrue(wizard.acceptDatabase(checked, pending));
				assertSame(pending, wizard.beginFinish());
				visited.add(wizard.step());
				return null;
			});
			assertEquals(List.of(WHERE, CONNECT, CHECK, DATABASE, DONE), visited);
		}
	}

	@Test
	void dropsAnOldCheckEvenAfterReturningToTheSameAddress() throws Exception {
		var checkStarted = new CountDownLatch(1);
		var releaseCheck = new CountDownLatch(1);
		long oldAttempt = beginRemote();
		var snapshot = onEdt(this::snapshot);
		var lateResult = new FutureTask<>(() -> {
			checkStarted.countDown();
			assertTrue(releaseCheck.await(5, TimeUnit.SECONDS));
			return onEdt(() -> {
				assertFalse(session.isCurrentCheck(oldAttempt));
				assertFalse(session.acceptRemote(oldAttempt, result(MANIFEST, Verdict.PUBLISHED),
					snapshot));
				return session.canPrepare();
			});
		});
		Thread thread = new Thread(lateResult, "late-wizard-check");
		thread.start();
		try {
			assertTrue(checkStarted.await(5, TimeUnit.SECONDS));
			onEdt(() -> {
				session.back();
				assertEquals(CONNECT, session.step());
				assertNotEquals(oldAttempt, session.beginCheck());
				return null;
			});
			releaseCheck.countDown();
			assertFalse(lateResult.get(5, TimeUnit.SECONDS));
		}
		finally {
			releaseCheck.countDown();
			thread.join(5000);
			assertFalse(thread.isAlive());
		}
	}

	@Test
	void cancelDropsPreparedConfiguration() throws Exception {
		auth.useForSession(SERVER_URI, "original");
		var original = auth.settingsFor(SERVER_URI);
		Path directory = root.resolve("cancelled");
		var checked = checkedRemote(Verdict.DIFFERENT);
		var pending = checked.prepare(directory, question -> true);
		onEdt(() -> {
			assertTrue(session.acceptDatabase(checked, pending));
			session.cancel();
			assertFalse(session.acceptDatabase(checked, pending));
			assertNull(session.beginFinish());
			return null;
		});
		assertFalse(Files.exists(directory));
		assertEquals(original, auth.settingsFor(SERVER_URI));
	}

	@Test
	void cancelAfterClearingDraftKeepsBothSavedAndSessionKeys() throws Exception {
		auth.save(SERVER_URI, "TEST_KEY", "saved");
		auth.useForSession(SERVER_URI, "session");
		long attempt = beginRemote();
		onEdt(() -> {
			var panel = new ServerConnectionPanel(auth, () -> SERVER, false);
			var field = Arrays.stream(panel.getComponents()).filter(JPasswordField.class::isInstance)
				.map(JPasswordField.class::cast).findFirst().orElseThrow();
			field.setText("draft");
			assertTrue(session.acceptRemote(attempt, result(MANIFEST, Verdict.PUBLISHED),
				panel.snapshot()));
			field.setText("");
			session.cancel();
			assertNull(session.beginFinish());
			return null;
		});
		assertEquals("session", auth.settingsFor(SERVER_URI).savedKey());
		assertEquals("saved", new ApiKeyStore(preferences).settingsFor(SERVER_URI).savedKey());
	}

	@Test
	void dimensionConflictKeepsPublishedAndCustomResultsOnCheck() throws Exception {
		for (Verdict verdict : List.of(Verdict.PUBLISHED, Verdict.DIFFERENT)) {
			try (var server = FakeEmbeddingServer.start()) {
				server.modelsListed(List.of(MODEL));
				server.vectorFor(text -> "probe".equals(text)
					? (verdict == Verdict.PUBLISHED ? new float[] { 1, 0 }
						: new float[] { 0, 1 })
					: new float[] { 1, 0, 0 });
				var metadata = ModelServerEmbeddingProvider.discover(server.address(), MODEL,
					ServerAuth.none());
				var provider = new ModelServerEmbeddingProvider(metadata.serverAddress(), MODEL,
					metadata.dimension(), ServerAuth.none());
				var fingerprint = FingerprintChecker.check(provider, MANIFEST, null);
				assertEquals(3, metadata.dimension());
				assertEquals(verdict, fingerprint.verdict());
				var result = new DatabaseConnectionChecks.RemoteResult(metadata, provider, MANIFEST,
					fingerprint);
				long attempt = beginRemote();
				onEdt(() -> {
					var panel = new ServerConnectionPanel(auth, server::address, false);
					assertFalse(session.acceptRemote(attempt, result, panel.snapshot()), verdict.name());
					assertEquals(CHECK, session.step());
					assertFalse(session.canPrepare());
					return null;
				});
			}
		}
	}

	@Test
	void fingerprintFailureOrMissingManifestKeepsCheckClosed() throws Exception {
		long attempt = beginRemote();
		onEdt(() -> {
			assertFalse(session.acceptRemote(attempt, result(MANIFEST, Verdict.CHECK_FAILED),
				snapshot()));
			assertFalse(session.acceptRemote(session.beginCheck(), result(null, Verdict.PUBLISHED),
				snapshot()));
			assertEquals(CHECK, session.step());
			assertFalse(session.canPrepare());
			assertNull(session.preparation());
			return null;
		});
		try (var children = Files.list(root)) {
			assertEquals(0, children.count());
		}
	}

	@Test
	void customRefusalCreatesNothing() throws Exception {
		var checked = checkedRemote(Verdict.DIFFERENT);
		Path directory = root.resolve("refused");
		assertThrows(IdentityRefusedException.class,
			() -> checked.prepare(directory, IdentityConsent.DENY));
		assertFalse(Files.exists(directory));
		assertNull(onEdt(session::beginFinish));
	}

	@Test
	void customConsentRecordsIdentityOnlyOnFinish() throws Exception {
		Path directory = root.resolve("custom");
		var checked = checkedRemote(Verdict.DIFFERENT);
		var pending = checked.prepare(directory, question -> true);
		assertTrue(pending.decision().addAllowed());
		assertFalse(Files.exists(directory));
		assertFalse(auth.hasSavedKey(SERVER_URI));
		onEdt(() -> session.acceptDatabase(checked, pending));
		onEdt(session::beginFinish).save();
		assertEquals(DatabaseIdentity.Kind.CUSTOM, DatabaseIdentityFile.read(directory).kind());
		assertEquals("draft", auth.settingsFor(SERVER_URI).savedKey());
	}

	@Test
	void missingStoreMetadataRefusesRowsBeforeCustomConsent() throws Exception {
		Path directory = Files.createDirectory(root.resolve("orphan"));
		Path functions = Files.writeString(
			directory.resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME), ROW);
		var checked = checkedRemote(Verdict.DIFFERENT);
		assertThrows(IdentityRefusedException.class,
			() -> checked.prepare(directory, question -> fail("Orphaned rows cannot be adopted")));
		assertEquals(ROW, Files.readString(functions));
		assertFalse(LocalEmbeddingBsimStore.isStore(directory));
		assertNull(onEdt(session::beginFinish));
	}

	@Test
	void finishRefusesRowsThatArrivedAfterPreparation() throws Exception {
		Path directory = Files.createDirectory(root.resolve("orphan-after-check"));
		var pending = checkedRemote(Verdict.DIFFERENT).prepare(directory, question -> true);
		Path functions = Files.writeString(
			directory.resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME), ROW);
		assertThrows(IdentityRefusedException.class, pending::save);
		assertEquals(ROW, Files.readString(functions));
		assertFalse(LocalEmbeddingBsimStore.isStore(directory));
		assertFalse(auth.hasSavedKey(SERVER_URI));
	}

	@Test
	void configuredLegacyRowsStillUseTheIdentityGuardWithoutCustomConsent() throws Exception {
		Path directory = root.resolve("legacy");
		LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(directory, SERVER, MODEL, 2));
		Path functions = Files.writeString(
			directory.resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME), ROW);
		var checked = checkedRemote(Verdict.DIFFERENT);
		var pending = checked.prepare(directory, question -> fail("Legacy rows cannot be adopted"));
		assertFalse(pending.decision().addAllowed());
		assertTrue(pending.decision().message().contains("its stored functions have not been checked yet"));
		pending.save();
		assertEquals(DatabaseIdentity.Kind.LEGACY_UNSCANNED,
			DatabaseIdentityFile.read(directory).kind());
		assertEquals(ROW, Files.readString(functions));
	}

	@Test
	void changedIdentityAfterPreparationLeavesAuthAndSelectionAlone() throws Exception {
		auth.useForSession(SERVER_URI, "original");
		var original = auth.settingsFor(SERVER_URI);
		Path directory = root.resolve("existing");
		LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(directory, SERVER, MODEL, 2));
		var checked = checkedRemote(Verdict.DIFFERENT);
		var pending = checked.prepare(directory, question -> true);
		var replacement =
			DatabaseIdentity.published(PUBLISHED_ID, InputRule.DEFAULT, 0.995, LocalDate.now());
		DatabaseIdentityFile.write(directory, replacement);

		assertThrows(IdentityRefusedException.class, pending::save);
		assertEquals(replacement, DatabaseIdentityFile.read(directory));
		assertEquals(original, auth.settingsFor(SERVER_URI));
		assertFalse(auth.hasSavedKey(SERVER_URI));
	}

	@Test
	void staleAuthSnapshotFailsBeforeCreatingTheDirectory() throws Exception {
		Path directory = root.resolve("stale-auth");
		var checked = checkedRemote(Verdict.PUBLISHED);
		var pending = checked.prepare(directory, IdentityConsent.DENY);
		auth.useForSession(SERVER_URI, "replacement");
		assertThrows(IOException.class, pending::save);
		assertFalse(Files.exists(directory));
		assertEquals("replacement", auth.settingsFor(SERVER_URI).savedKey());
	}

	@Test
	void staleBuiltinGenerationRequiresAnotherCheck() throws Exception {
		var checked = onEdt(() -> {
			session.advanceToConnect(Route.BUILTIN);
			assertTrue(session.acceptBuiltin(session.beginCheck(), builtin()));
			return session.preparation();
		});
		Path directory = root.resolve("builtin");
		var pending = checked.prepare(directory, IdentityConsent.DENY);
		var failure = assertThrows(IOException.class, pending::save);
		assertFalse(Files.exists(directory));
		onEdt(() -> {
			assertTrue(session.acceptDatabase(checked, pending));
			assertSame(pending, session.beginFinish());
			session.finishFailed(pending, failure);
			assertEquals(CHECK, session.step());
			return null;
		});
	}

	@Test
	void finishCanBeAcceptedOnlyOnceBeforeRetryingALocalWriteFailure() throws Exception {
		var checked = checkedRemote(Verdict.PUBLISHED);
		var pending = checked.prepare(root.resolve("db"), IdentityConsent.DENY);
		onEdt(() -> {
			assertTrue(session.acceptDatabase(checked, pending));
			assertSame(pending, session.beginFinish());
			assertNull(session.beginFinish());
			session.finishFailed(pending, new IOException("Disk failure"));
			assertEquals(DATABASE, session.step());
			assertSame(checked, session.preparation());
			assertNull(session.beginFinish());
			assertTrue(session.acceptDatabase(checked, pending));
			assertSame(pending, session.beginFinish());
			return null;
		});
	}

	@Test
	void preparationRejectsFilesAndIncompatibleDatabases() throws Exception {
		var checked = checkedRemote(Verdict.PUBLISHED);
		Path file = Files.createFile(root.resolve("file"));
		assertThrows(IOException.class, () -> checked.prepare(file, IdentityConsent.DENY));
		Path wrongDimension = root.resolve("wrong-dimension");
		LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(wrongDimension, SERVER, MODEL, 3));
		var mismatch = assertThrows(IOException.class,
			() -> checked.prepare(wrongDimension, IdentityConsent.DENY));
		assertTrue(mismatch.getMessage().contains("server's dimension 2"));
		assertTrue(mismatch.getMessage().contains("database's dimension 3"));
	}

	@Test
	void existingDatabaseCanBeSavedEvenWhenItsIdentityRefusesAdds() throws Exception {
		var checked = checkedRemote(Verdict.PUBLISHED);
		Path otherIdentity = root.resolve("other-identity");
		LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(otherIdentity, SERVER, MODEL, 2));
		DatabaseIdentityFile.write(otherIdentity,
			DatabaseIdentity.published("other-model", InputRule.DEFAULT, 0.995, LocalDate.now()));
		var pending = checked.prepare(otherIdentity, IdentityConsent.DENY);
		assertFalse(pending.decision().addAllowed());
		assertTrue(pending.decision().message().contains("other-model"));
		pending.save();
		assertEquals("other-model", DatabaseIdentityFile.read(otherIdentity).modelId());
	}

	@Test
	void existingCustomDatabaseUsesItsOwnProbes() throws Exception {
		try (var server = FakeEmbeddingServer.start()) {
			server.vectorFor(text -> CUSTOM_VECTORS[0]);
			var provider = new ModelServerEmbeddingProvider(server.address(), MODEL, 2,
				ServerAuth.none());
			try {
				var fingerprint = FingerprintChecker.checkCached(provider, MANIFEST, null);
				assertEquals(Verdict.DIFFERENT, fingerprint.verdict());
				var result = new DatabaseConnectionChecks.RemoteResult(
					new EmbeddingServerMetadata(server.address(), MODEL, 2), provider, MANIFEST,
					fingerprint);
				var checked = onEdt(() -> {
					session.advanceToConnect(Route.PROVIDED);
					var panel = new ServerConnectionPanel(auth, server::address, false);
					assertTrue(session.acceptRemote(session.beginCheck(), result, panel.snapshot()));
					return session.preparation();
				});
				Path directory = root.resolve("existing-custom");
				LocalEmbeddingBsimStore.create(
					new EmbeddingDatabaseConfig(directory, server.address(), MODEL, 2));
				DatabaseIdentityFile.write(directory, DatabaseIdentity.custom(CUSTOM_VECTORS,
					InputRule.DEFAULT, 0.995, LocalDate.now()));
				int probes = server.embeddingRequests().size();
				var consentCalls = new AtomicInteger();
				var pending = checked.prepare(directory, question -> {
					consentCalls.incrementAndGet();
					return false;
				});
				assertTrue(pending.decision().addAllowed());
				assertEquals(0, consentCalls.get());
				assertEquals(probes, server.embeddingRequests().size());
			}
			finally {
				FingerprintChecker.forget(provider);
			}
		}
	}

	@Test
	void freshCustomProbeMustStillMatchTheCheckedDimension() throws Exception {
		try (var server = FakeEmbeddingServer.start()) {
			server.vectorFor(text -> CUSTOM_VECTORS[0]);
			var provider = new ModelServerEmbeddingProvider(server.address(), MODEL, 2,
				ServerAuth.none());
			try {
				var result = new DatabaseConnectionChecks.RemoteResult(
					new EmbeddingServerMetadata(server.address(), MODEL, 2), provider, MANIFEST,
					FingerprintChecker.checkCached(provider, MANIFEST, null));
				long attempt = beginRemote();
				var checked = onEdt(() -> {
					var panel = new ServerConnectionPanel(auth, server::address, false);
					assertTrue(session.acceptRemote(attempt, result, panel.snapshot()));
					return session.preparation();
				});
				Path directory = root.resolve("fresh-custom");
				LocalEmbeddingBsimStore.create(
					new EmbeddingDatabaseConfig(directory, server.address(), MODEL, 2));
				DatabaseIdentityFile.write(directory, DatabaseIdentity.custom(CUSTOM_VECTORS,
					InputRule.DEFAULT, 0.995, LocalDate.now()));

				FingerprintChecker.forget(provider);
				server.vectorFor(text -> new float[] { 0, 1, 0 });
				var error = assertThrows(IOException.class,
					() -> checked.prepare(directory, IdentityConsent.DENY));
				assertTrue(error.getMessage().contains("discovery returned 2 dimensions"));
				assertTrue(error.getMessage().contains("fingerprint returned 3"));
			}
			finally {
				FingerprintChecker.forget(provider);
			}
		}
	}

	private long beginRemote() throws Exception {
		return onEdt(() -> {
			session.advanceToConnect(Route.PROVIDED);
			return session.beginCheck();
		});
	}

	private SetupWizardSession.Preparation checkedRemote(Verdict verdict) throws Exception {
		long attempt = beginRemote();
		return onEdt(() -> {
			assertTrue(session.acceptRemote(attempt, result(MANIFEST, verdict), snapshot()));
			return session.preparation();
		});
	}

	private ServerConnectionPanel.Snapshot snapshot() {
		var panel = new ServerConnectionPanel(auth, () -> SERVER, false);
		Arrays.stream(panel.getComponents()).filter(JPasswordField.class::isInstance)
			.map(JPasswordField.class::cast).findFirst().orElseThrow().setText("draft");
		Arrays.stream(panel.getComponents()).filter(JCheckBox.class::isInstance)
			.map(JCheckBox.class::cast).findFirst().orElseThrow().setSelected(true);
		return panel.snapshot();
	}

	private DatabaseConnectionChecks.RemoteResult result(FingerprintManifest manifest, Verdict verdict) {
		return new DatabaseConnectionChecks.RemoteResult(new EmbeddingServerMetadata(SERVER, MODEL, 2),
			new ModelServerEmbeddingProvider(SERVER, MODEL, 2, ServerAuth.none()), manifest,
			fingerprint(verdict));
	}

	private StartBuiltinEngineTask.Result builtin() {
		var model = new ManifestFile("model.gguf", ManifestFile.Kind.MODEL, "gguf", "Q8_0", 1,
			"0".repeat(64), null, null, null, List.of());
		var config = new EngineConfig("stub", null, model, 32768, 1);
		var endpoint = new EngineEndpoint(URI.create("http://127.0.0.1:1"), "stub", "CPU", config,
			root.resolve("stopped-launcher"), "old-generation");
		return new StartBuiltinEngineTask.Result(
			new VerifiedEngine(endpoint, MANIFEST, fingerprint(Verdict.PUBLISHED), ""), null);
	}

	private static FingerprintResult fingerprint(Verdict verdict) {
		float[][] vectors = switch (verdict) {
			case CHECK_FAILED -> null;
			case PUBLISHED -> PUBLISHED_VECTORS;
			default -> CUSTOM_VECTORS;
		};
		return new FingerprintResult(verdict, 1, "test", OptionalInt.of(32768), vectors);
	}

	private static float[][] vectors(float x, float y) {
		return Collections.nCopies(16, new float[] { x, y }).toArray(float[][]::new);
	}

	private static <T> T onEdt(Callable<T> call) throws Exception {
		var task = new FutureTask<>(call);
		SwingUtilities.invokeAndWait(task);
		return task.get();
	}
}
