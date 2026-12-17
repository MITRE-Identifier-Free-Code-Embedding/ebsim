package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import java.time.LocalDate;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.SwingUtilities;

import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

import ghidra.features.bsim.embedding.identity.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IdentityTextTest {
	private static final LocalDate VERIFIED = LocalDate.of(2026, 11, 24);

	@Test
	void publishedStatus() {
		var identity = DatabaseIdentity.published("BUSTA-IFCE-Qwen3-0.6B", InputRule.DEFAULT,
			0.995, VERIFIED);
		assertEquals("BUSTA-IFCE-Qwen3-0.6B, verified Nov 24", status(identity));
	}

	@Test
	void customStatus() {
		float[][] probes = new float[16][1];
		assertEquals("Custom model, verified Nov 24 (results are not from the published "
			+ "BUSTA-IFCE-Qwen3-0.6B)",
			status(DatabaseIdentity.custom(probes, InputRule.DEFAULT, 0.995, VERIFIED)));
	}

	@Test
	void unscannedStatus() {
		assertEquals("Model not yet verified (database from EBSim 1.3 or earlier; "
			+ "stored functions not checked yet)", status(DatabaseIdentity.LEGACY_UNSCANNED));
	}

	@Test
	void cleanStatus() {
		assertEquals("Model not yet verified (database from EBSim 1.3 or earlier). "
			+ "It is recorded at the next search or add with a matching server.",
			status(DatabaseIdentity.legacy(new BodyScanResult(6, 0, 10, 20))));
	}

	@Test
	void differingStatus() {
		assertEquals("Model not yet verified. 3 of 6 stored functions need re-embedding "
			+ "(their text starts or ends with space characters EBSim now removes); "
			+ "adding functions is refused until then.",
			status(DatabaseIdentity.legacy(new BodyScanResult(6, 3, 10, 20))));
	}

	@Test
	void emptyStatus() {
		assertEquals("Not recorded yet (recorded with the first functions added)",
			status(DatabaseIdentity.NEW_EMPTY));
	}

	@Test
	void invalidStatus() {
		assertEquals("Unreadable identity record: invalid format",
			status(DatabaseIdentity.invalid("invalid format")));
	}

	@Test
	void rebuildLockAddsStatus() {
		var report = new IdentityReport(DatabaseIdentity.LEGACY_UNSCANNED, Optional.empty(),
			false, Optional.of(Path.of("ebsim-rebuild.lock")), false, Optional.empty());
		assertEquals("Model not yet verified (database from EBSim 1.3 or earlier; "
			+ "stored functions not checked yet). A database write is in progress.",
			IdentityText.statusLine(report));
	}

	@Test
	void interruptRetractsQueuedPrompt() throws Exception {
		queuedPromptIsSkipped(true);
	}

	@Test
	void taskCancellationSkipsQueuedPrompt() throws Exception {
		queuedPromptIsSkipped(false);
	}

	private static void queuedPromptIsSkipped(boolean interrupt) throws Exception {
		var edtEntered = new CountDownLatch(1);
		var releaseEdt = new CountDownLatch(1);
		var monitor = new TaskMonitorAdapter(true);
		var called = new AtomicBoolean();
		var response = new AtomicReference<String>();
		SwingUtilities.invokeLater(() -> {
			edtEntered.countDown();
			try {
				releaseEdt.await();
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
		});
		var waiting = new CountDownLatch(1);
		var worker = new Thread(() -> {
			waiting.countDown();
			response.set(IdentityText.onSwing(monitor, () -> {
				called.set(true);
				return "shown";
			}, "skipped"));
		});
		try {
			assertTrue(edtEntered.await(5, TimeUnit.SECONDS));
			worker.start();
			assertTrue(waiting.await(5, TimeUnit.SECONDS));
			long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
			while (worker.getState() != Thread.State.WAITING && System.nanoTime() < deadline) {
				Thread.sleep(1);
			}
			assertEquals(Thread.State.WAITING, worker.getState());
			if (interrupt) {
				worker.interrupt();
				worker.join(5000);
				assertFalse(worker.isAlive());
			}
			else {
				monitor.cancel();
			}
			worker.join(1000);
			assertFalse(worker.isAlive(), "cancellation must release the worker while the EDT is blocked");
		}
		finally {
			releaseEdt.countDown();
			worker.join(5000);
		}
		SwingUtilities.invokeAndWait(() -> {});
		assertEquals("skipped", response.get());
		assertFalse(called.get());
	}

	@Test
	void eitherAnswerConsumesTheOffer(@TempDir Path dir) throws Exception {
		for (boolean accept : new boolean[] { false, true }) {
			Path db = LegacyDatabaseFixture.withDiffering(dir.resolve("db-" + accept));
			DatabaseIdentityFile.readScanning(db, TaskMonitor.DUMMY);
			var monitor = new TaskMonitorAdapter(true);
			IdentityText.OfferClaim claim = () -> DatabaseIdentityFile.claimReembedOffer(db);
			IdentityText.OfferAnswer answer = IdentityText.onSwing(monitor,
				() -> IdentityText.displayOffer(monitor, claim, () -> accept),
				IdentityText.OfferAnswer.NOT_SHOWN);
			assertEquals(accept ? IdentityText.OfferAnswer.ACCEPTED : IdentityText.OfferAnswer.DECLINED,
				answer);
			assertTrue(DatabaseIdentityFile.reembedOffered(db).isPresent());
			assertEquals(IdentityText.OfferAnswer.NOT_SHOWN, IdentityText.onSwing(monitor,
				() -> IdentityText.displayOffer(monitor, claim, () -> fail("repeated prompt")),
				IdentityText.OfferAnswer.NOT_SHOWN));
		}
	}

	@Test
	void cancellationBeforeAnOfferOpensDoesNotClaimIt(@TempDir Path dir) throws Exception {
		Path db = LegacyDatabaseFixture.withDiffering(dir);
		var monitor = new TaskMonitorAdapter(true);
		monitor.cancel();
		assertEquals(IdentityText.OfferAnswer.NOT_SHOWN, IdentityText.displayOffer(monitor,
			() -> DatabaseIdentityFile.claimReembedOffer(db), () -> fail("opened cancelled prompt")));
		assertTrue(DatabaseIdentityFile.reembedOffered(db).isEmpty());
	}

	@Test
	void reembedOfferText() {
		assertEquals("3 of the 6 stored functions in this database were embedded from text that "
			+ "starts or ends with space characters EBSim now removes. Adding functions is refused "
			+ "until they are re-embedded. Re-embed these 3 functions now with the configured "
			+ "server? Every other function is left as is.", IdentityText.reembedOffer(3, 6));
	}

	@Test
	void subtitleShowsNotesAndWarningsOnly() {
		assertEquals("", IdentityText.subtitlePrefix(decision(IdentityDecision.Severity.OK)));
		assertEquals("decision", IdentityText.subtitlePrefix(decision(IdentityDecision.Severity.NOTE)));
		assertEquals("decision", IdentityText.subtitlePrefix(decision(IdentityDecision.Severity.WARNING)));
	}

	private static IdentityDecision decision(IdentityDecision.Severity severity) {
		return new IdentityDecision(true, false, severity, "decision", null, null);
	}

	private static String status(DatabaseIdentity identity) {
		return IdentityText.statusLine(new IdentityReport(identity, Optional.empty(), false,
			Optional.empty(), false, Optional.empty()));
	}
}
