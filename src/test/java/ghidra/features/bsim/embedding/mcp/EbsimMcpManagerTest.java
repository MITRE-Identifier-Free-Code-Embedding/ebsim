package ghidra.features.bsim.embedding.mcp;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.program.model.listing.Program;

class EbsimMcpManagerTest {

	@Test
	void currentProgramDefaultsToNullAndTracksActivation(@TempDir Path dir) {
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);
		assertNull(m.getCurrentProgram(), "no program is active until activated");

		Program sentinel = EbsimMcpBackendTest.fakeProgram();
		m.programActivated(sentinel);
		assertSame(sentinel, m.getCurrentProgram());

		m.programDeactivated(sentinel);
		assertNull(m.getCurrentProgram(), "deactivating the only active program resets to null");
	}

	@Test
	void secondWindowActivatingSameProgramKeepsItCurrentUntilBothDeactivate(@TempDir Path dir) {
		// Two tool windows can both have the same program open. Closing/deactivating it in
		// one window must not drop the process-wide current program while the other window
		// still has it active -- this is the refcounting this class exists for.
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);
		Program x = EbsimMcpBackendTest.fakeProgram();

		m.programActivated(x);
		m.programActivated(x);
		assertSame(x, m.getCurrentProgram());

		m.programDeactivated(x);
		assertSame(x, m.getCurrentProgram(),
			"one window closing must not clear a program still active in another window");

		m.programDeactivated(x);
		assertNull(m.getCurrentProgram(), "once every window has deactivated it, it is no longer current");
	}

	@Test
	void deactivatingMostRecentFallsBackToStillActiveProgram(@TempDir Path dir) {
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);
		Program x = EbsimMcpBackendTest.fakeProgram();
		Program y = EbsimMcpBackendTest.fakeProgram();

		m.programActivated(x);
		m.programActivated(y);
		assertSame(y, m.getCurrentProgram(), "the most recently activated program is current");

		m.programDeactivated(y);
		assertSame(x, m.getCurrentProgram(),
			"deactivating the most recent program falls back to the still-open one, not null");
	}

	@Test
	void reactivatingAProgramMovesItToMostRecent(@TempDir Path dir) {
		// x is activated by a second window while y is already current; this both bumps x's
		// refcount to 2 (two windows now have x open) and moves x back to most-recent.
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);
		Program x = EbsimMcpBackendTest.fakeProgram();
		Program y = EbsimMcpBackendTest.fakeProgram();

		m.programActivated(x);
		m.programActivated(y);
		m.programActivated(x);
		assertSame(x, m.getCurrentProgram(), "re-activating x makes it most-recent again");

		m.programDeactivated(x);
		assertSame(x, m.getCurrentProgram(),
			"x is still active in the other window that re-activated it");

		m.programDeactivated(x);
		assertSame(y, m.getCurrentProgram(),
			"once x's last reference is gone, current falls back to the still-active y");
	}

	@Test
	void deactivatingUntrackedOrNullProgramIsNoOp(@TempDir Path dir) {
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);
		Program x = EbsimMcpBackendTest.fakeProgram();
		Program untracked = EbsimMcpBackendTest.fakeProgram();

		m.programActivated(x);
		m.programDeactivated(null);
		m.programDeactivated(untracked);
		assertSame(x, m.getCurrentProgram(),
			"deactivating null or an untracked program must not disturb the current program");

		m.programActivated(null);
		assertSame(x, m.getCurrentProgram(), "activating null must not change the current program");
	}

	@Test
	void reportProgramIgnoresRedundantActivationOfTheSameProgram(@TempDir Path dir) {
		// Simulates one EmbeddingBSimPlugin instance whose startup seed and a framework
		// programActivated(Program) callback both fire for the same already-open program:
		// the second report must not double-count it in the manager's refcount.
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);
		Program x = EbsimMcpBackendTest.fakeProgram();

		Program reported = m.reportProgram(null, x);
		assertSame(x, reported);
		assertSame(x, m.getCurrentProgram());

		reported = m.reportProgram(reported, x);
		assertSame(x, reported, "reporting the same program again is a no-op");

		// A single deactivation is only enough to clear the current program if x was
		// counted once, not twice.
		reported = m.reportProgram(reported, null);
		assertNull(reported);
		assertNull(m.getCurrentProgram(), "reporting the same program twice must count it only once");
	}

	@Test
	void reportProgramSwitchingThenClearingLeavesNoneActive(@TempDir Path dir) {
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);
		Program x = EbsimMcpBackendTest.fakeProgram();
		Program y = EbsimMcpBackendTest.fakeProgram();

		Program reported = m.reportProgram(null, x);
		reported = m.reportProgram(reported, y);
		assertSame(y, reported);
		assertSame(y, m.getCurrentProgram());

		reported = m.reportProgram(reported, null);
		assertNull(reported);
		assertNull(m.getCurrentProgram(), "closing the reported program leaves none active");
	}

	@Test
	void ensureStartedIsIdempotentAndStops(@TempDir Path dir) {
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);
		m.registerTool(EbsimMcpBackendTest.fake("ebsim_ping", true));

		m.ensureStarted();
		int p1 = m.currentPort();

		m.ensureStarted();
		assertEquals(p1, m.currentPort(), "second ensureStarted is a no-op");
		assertTrue(m.isRunning());

		m.shutdown();
		assertFalse(m.isRunning());
		assertTrue(EbsimMcpPortFile.read(dir.resolve("ebsim-mcp.json")).isEmpty());
	}

	@Test
	void disabledDoesNotStart(@TempDir Path dir) {
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, false, false), dir);
		m.ensureStarted();
		assertFalse(m.isRunning());
	}

	@Test
	void registerToolDedupesByName(@TempDir Path dir) {
		var m = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);

		m.registerTool(EbsimMcpBackendTest.fake("ebsim_ping", true));
		assertEquals(1, m.registeredToolCount());

		// Simulates a second init()/tool-window cycle re-registering the same
		// tool name: this must replace the prior entry, not append to it.
		m.registerTool(EbsimMcpBackendTest.fake("ebsim_ping", true));
		assertEquals(1, m.registeredToolCount(),
			"re-registering the same tool name must not grow the tool list");

		m.registerTool(EbsimMcpBackendTest.fake("ebsim_other", true));
		assertEquals(2, m.registeredToolCount());
	}
}
