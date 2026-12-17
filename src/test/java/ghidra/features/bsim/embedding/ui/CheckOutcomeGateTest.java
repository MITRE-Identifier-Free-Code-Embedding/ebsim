package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.Collections;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.ProjectDefaultDatabaseSpec;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;

class CheckOutcomeGateTest {
	@Test
	void builtInActionRunsOnlyWhileItsModeIsSelected() {
		var address = new AtomicReference<>("ebsim-builtin:");
		var gate = new CheckOutcomeGate(() -> true, address::get);
		AtomicBoolean accepted = new AtomicBoolean();
		assertTrue(gate.applyIfAccepted("ebsim-builtin:", () -> accepted.set(true)));
		assertTrue(accepted.get());
		address.set(SERVER);
		assertFalse(gate.applyIfAccepted("ebsim-builtin:", () -> fail("mode changed")));
		gate.cancel();
		assertFalse(gate.applyIfAccepted(SERVER, () -> fail("dialog cancelled")));
	}

	private static final String SERVER = "http://127.0.0.1:8011/v1/models";
	private static final URI SERVER_URI = URI.create(SERVER);

	private final MemoryPreferences node = new MemoryPreferences();
	private final ApiKeyStore store = new ApiKeyStore(node);

	/** The OK button's success action: apply the snapshot taken when OK was pressed. */
	private ServerConnectionPanel.Snapshot typedAndSaved() {
		ServerConnectionPanel panel = new ServerConnectionPanel(store, () -> SERVER);
		panel.envVarField().setText("TEAM_KEY");
		panel.keyField().setText("typed-key");
		panel.saveKeyBox().setSelected(true);
		return panel.snapshot();
	}

	/** What runServerCheck's done() does: act on the result only when the gate accepts it. */
	private static boolean actIfAccepted(CheckOutcomeGate gate, Runnable action) {
		if (!gate.accepts(SERVER)) {
			return false;
		}
		action.run();
		return true;
	}

	@Test
	void customConsentUsesTheCheckedConnectionAndRefusalKeepsCredentials(@TempDir Path dir)
			throws IOException {
		store.useForSession(SERVER_URI, "original");
		var snapshot = typedAndSaved();

		assertThrows(IdentityRefusedException.class, () -> prepare(dir, snapshot, question -> {
			assertEquals("This server is not BUSTA-IFCE-Qwen3-0.6B. Create a custom-model database?",
				question);
			assertEquals("original", store.settingsFor(SERVER_URI).savedKey());
			return false;
		}));

		assertEquals("original", store.settingsFor(SERVER_URI).savedKey());
		assertFalse(store.hasSavedKey(SERVER_URI));
		assertFalse(Files.exists(dir.resolve("db")));
	}

	@Test
	void snapshotInvalidatedDuringConsentDoesNotConfigureOrApplyCredentials(@TempDir Path dir)
			throws IOException {
		var gate = new CheckOutcomeGate(() -> true, () -> SERVER);
		var snapshot = typedAndSaved();
		var prepared = prepare(dir, snapshot, question -> {
			store.useForSession(SERVER_URI, "replacement");
			return true;
		});

		assertFalse(gate.applyIfAccepted(SERVER, snapshot, SERVER_URI, prepared::save,
			() -> fail("selected a stale configuration")));
		assertEquals("replacement", store.settingsFor(SERVER_URI).savedKey());
		assertFalse(store.hasSavedKey(SERVER_URI));
		assertFalse(Files.exists(dir.resolve("db")));
	}

	@Test
	void acceptedConfigureWritesCustomIdentityBeforeApplyingCredentials(@TempDir Path dir)
			throws IOException {
		var gate = new CheckOutcomeGate(() -> true, () -> SERVER);
		var snapshot = typedAndSaved();
		var prepared = prepare(dir, snapshot, question -> true);

		assertTrue(gate.applyIfAccepted(SERVER, snapshot, SERVER_URI, () -> {
			assertFalse(store.hasSavedKey(SERVER_URI));
			prepared.save();
		}, () -> assertTrue(store.hasSavedKey(SERVER_URI))));
		assertEquals(DatabaseIdentity.Kind.CUSTOM, DatabaseIdentityFile.read(dir.resolve("db")).kind());
		assertEquals("typed-key", store.settingsFor(SERVER_URI).savedKey());
	}

	@Test
	void failedConfigurationWriteKeepsCredentials() {
		var gate = new CheckOutcomeGate(() -> true, () -> SERVER);
		var snapshot = typedAndSaved();
		store.useForSession(URI.create("http://another.example:8080"), "unrelated");
		assertThrows(IOException.class, () -> gate.applyIfAccepted(SERVER, snapshot, SERVER_URI,
			() -> { throw new IOException("configuration write failed"); },
			() -> fail("selected a failed configuration")));
		assertFalse(store.hasSavedKey(SERVER_URI));
		assertNull(store.settingsFor(SERVER_URI).savedKey());
	}

	@Test
	void identityConflictSkipsActiveSelectionAndProjectDefaultUpdate(@TempDir Path directory)
			throws IOException {
		var gate = new CheckOutcomeGate(() -> true, () -> SERVER);
		var snapshot = typedAndSaved();
		var prepared = prepare(directory, snapshot, question -> true);
		var prior = new EmbeddingDatabaseConfig(directory.resolve("prior"), SERVER, "prior", 2);
		var selected = new AtomicReference<>(prior);
		Path spec = directory.resolve("project.embedding-bsim.properties");
		ProjectDefaultDatabaseSpec.fromConfig(spec, prior).save();
		var proposedDefault = ProjectDefaultDatabaseSpec.fromConfig(spec, prepared.config());
		LocalEmbeddingBsimStore.create(prepared.config());
		DatabaseIdentityFile.write(prepared.config().directory(),
			DatabaseIdentity.published("concurrent-model", InputRule.DEFAULT, 0.995, LocalDate.now()));

		assertThrows(IdentityRefusedException.class,
			() -> gate.applyIfAccepted(SERVER, snapshot, SERVER_URI, prepared::save, () -> {
				selected.set(prepared.config());
				assertDoesNotThrow(proposedDefault::save);
			}));
		assertSame(prior, selected.get());
		assertTrue(ProjectDefaultDatabaseSpec.load(spec).matches(prior));
		assertFalse(store.hasSavedKey(SERVER_URI));
	}

	private static IdentityGuard.PreparedConfiguration prepare(Path dir,
			ServerConnectionPanel.Snapshot snapshot, IdentityConsent consent) throws IOException {
		var config = new EmbeddingDatabaseConfig(dir.resolve("db"), SERVER, "custom", 2);
		var auth = ServerAuth.resolve(SERVER_URI, unused -> null, snapshot.pendingSettings(SERVER_URI));
		var provider = new ModelServerEmbeddingProvider(SERVER, "custom", 2, auth);
		float[][] probes = Collections.nCopies(16, new float[] { 1, 0 }).toArray(float[][]::new);
		float[][] custom = Collections.nCopies(16, new float[] { 0, 1 }).toArray(float[][]::new);
		var manifest = new FingerprintManifest("BUSTA-IFCE-Qwen3-0.6B", 2,
			Collections.nCopies(16, "probe"), probes, 0.995);
		var checked = new FingerprintResult(FingerprintResult.Verdict.DIFFERENT, 0,
			"Different model", OptionalInt.of(32768), custom);
		return IdentityGuard.prepareConfigure(config, provider, manifest, checked, consent);
	}

	@Test
	void forgottenInFlightOkDoesNotSelectOrDisposeAndFreshRetryWorks() {
		CheckOutcomeGate gate = new CheckOutcomeGate(() -> true, () -> SERVER);
		ServerConnectionPanel panel = new ServerConnectionPanel(store, () -> SERVER);
		panel.keyField().setText("typed-key");
		panel.saveKeyBox().setSelected(true);
		ServerConnectionPanel.Snapshot snapshot = panel.snapshot();
		panel.forgetKey();
		AtomicBoolean selectedAndDisposed = new AtomicBoolean();
		assertFalse(gate.applyIfAccepted(SERVER, snapshot, SERVER_URI,
			() -> selectedAndDisposed.set(true)));
		assertFalse(selectedAndDisposed.get());
		assertTrue(gate.isOpen());
		assertNull(store.settingsFor(SERVER_URI).savedKey());
		assertFalse(store.hasSavedKey(SERVER_URI));
		assertTrue(gate.applyIfAccepted(SERVER, panel.snapshot(), SERVER_URI,
			() -> selectedAndDisposed.set(true)));
		assertTrue(selectedAndDisposed.get());
		assertNull(store.settingsFor(SERVER_URI).savedKey());
	}

	@Test
	void blankKeyReplacementDoesNotAcceptDatabaseMetadata() {
		store.useForSession(SERVER_URI, "original");
		ServerConnectionPanel panel = new ServerConnectionPanel(store, () -> SERVER);
		ServerConnectionPanel.Snapshot snapshot = panel.snapshot();
		store.useForSession(SERVER_URI, "replacement");
		CheckOutcomeGate gate = new CheckOutcomeGate(() -> true, () -> SERVER);
		assertFalse(gate.applyIfAccepted(SERVER, snapshot, SERVER_URI,
			() -> fail("stale result selected database metadata")));
		assertEquals("replacement", store.settingsFor(SERVER_URI).savedKey());
	}

	@Test
	void openDialogLetsTheCheckResultApply() {
		CheckOutcomeGate gate = new CheckOutcomeGate(() -> true, () -> SERVER);
		ServerConnectionPanel.Snapshot snapshot = typedAndSaved();
		assertTrue(gate.isOpen());
		assertTrue(gate.applyIfAccepted(SERVER, snapshot, SERVER_URI, () -> {}));
		assertTrue(store.hasSavedKey(SERVER_URI));
	}

	@Test
	void cancelDuringTheCheckAppliesNothing() {
		CheckOutcomeGate gate = new CheckOutcomeGate(() -> true, () -> SERVER);
		ServerConnectionPanel.Snapshot snapshot = typedAndSaved();
		gate.cancel();
		assertFalse(gate.isOpen());
		assertFalse(gate.applyIfAccepted(SERVER, snapshot, SERVER_URI, () -> {}));
		assertFalse(store.hasSavedKey(SERVER_URI));
		assertNull(store.settingsFor(SERVER_URI).savedKey());
		assertTrue(node.values().isEmpty(), node.values().toString());
	}

	@Test
	void closedOrHiddenDialogAppliesNothing() {
		AtomicBoolean showing = new AtomicBoolean(true);
		CheckOutcomeGate gate = new CheckOutcomeGate(showing::get, () -> SERVER);
		ServerConnectionPanel.Snapshot snapshot = typedAndSaved();
		showing.set(false);
		assertFalse(gate.isOpen());
		assertFalse(gate.applyIfAccepted(SERVER, snapshot, SERVER_URI, () -> {}));
		assertNull(store.settingsFor(SERVER_URI).savedKey());
	}

	@Test
	void failureIsNotShownAfterCancel() {
		CheckOutcomeGate gate = new CheckOutcomeGate(() -> true, () -> SERVER);
		AtomicBoolean failureShown = new AtomicBoolean();
		gate.cancel();
		actIfAccepted(gate, () -> failureShown.set(true));
		assertFalse(failureShown.get());
	}

	@Test
	void addressEditDuringTheCheckAppliesNothing() {
		AtomicReference<String> field = new AtomicReference<>(SERVER);
		CheckOutcomeGate gate = new CheckOutcomeGate(() -> true, field::get);
		ServerConnectionPanel.Snapshot snapshot = typedAndSaved();
		field.set("http://other.example:8011/v1");
		assertFalse(gate.applyIfAccepted(SERVER, snapshot, SERVER_URI, () -> {}));
		assertTrue(node.values().isEmpty(), node.values().toString());
	}

	@Test
	void checkStaysCurrentWhileTheFieldHoldsTheCheckedAddress() {
		assertTrue(CheckOutcomeGate.isCurrent("http://a:1", " http://a:1 "));
	}

	@Test
	void checkIsStaleOnceTheAddressChanged() {
		assertFalse(CheckOutcomeGate.isCurrent("http://a:1", "http://a:2"));
		assertFalse(CheckOutcomeGate.isCurrent("http://a:1", null));
	}

	@Test
	void resultForTheAddressStillInTheFieldIsAccepted() {
		CheckOutcomeGate gate = new CheckOutcomeGate(() -> true, () -> " http://a:1 ");
		assertTrue(gate.accepts("http://a:1"));
	}

	@Test
	void resultIsDroppedOnceTheAddressIsEdited() {
		AtomicReference<String> field = new AtomicReference<>("http://a:1");
		CheckOutcomeGate gate = new CheckOutcomeGate(() -> true, field::get);
		field.set("http://a:2");
		assertTrue(gate.isOpen());
		assertFalse(gate.accepts("http://a:1"));
	}

	@Test
	void resultIsDroppedAfterCancelOrCloseEvenForTheSameAddress() {
		AtomicBoolean showing = new AtomicBoolean(true);
		CheckOutcomeGate cancelled = new CheckOutcomeGate(() -> true, () -> "http://a:1");
		cancelled.cancel();
		assertFalse(cancelled.accepts("http://a:1"));
		CheckOutcomeGate closed = new CheckOutcomeGate(showing::get, () -> "http://a:1");
		showing.set(false);
		assertFalse(closed.accepts("http://a:1"));
	}
}
