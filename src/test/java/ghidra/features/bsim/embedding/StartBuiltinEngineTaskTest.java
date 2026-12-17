package ghidra.features.bsim.embedding;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.CancellationException;

import javax.swing.JTextArea;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.VerifiedEngine;
import ghidra.features.bsim.embedding.engine.EngineEndpoint;
import ghidra.features.bsim.embedding.identity.IdentityDecision;
import ghidra.features.bsim.embedding.identity.IdentityRefusedException;
import ghidra.features.bsim.embedding.ui.CheckOutcomeGate;
import ghidra.util.task.CancelledListener;
import ghidra.util.task.TaskMonitorAdapter;

class StartBuiltinEngineTaskTest {
	@Test
	void decliningConsentSkipsDownloadsAndConfiguration(@TempDir Path root) {
		Path db = root.resolve("db");
		var task = new StartBuiltinEngineTask(db, (files, total) -> false,
			(consent, progress, cancelled) -> {
				consent.confirm(List.of(), 1);
				fail("startup continued past declined consent");
				return null;
			});
		task.monitoredRun(new TaskMonitorAdapter());
		assertNull(task.result());
		assertNull(task.failure());
		assertFalse(Files.exists(db));
	}

	@Test
	void monitorCancellationAbortsTheTaskWithoutTouchingTheLauncher(@TempDir Path root) {
		var monitor = new TaskMonitorAdapter(true);
		Process launcher = new Process() {
			@Override public OutputStream getOutputStream() {
				return fail("Only startup owns the launcher command pipe");
			}
			@Override public InputStream getInputStream() { return InputStream.nullInputStream(); }
			@Override public InputStream getErrorStream() { return InputStream.nullInputStream(); }
			@Override public int waitFor() { return 0; }
			@Override public int exitValue() { throw new IllegalThreadStateException(); }
			@Override public void destroy() { fail("Only startup owns the launcher"); }
		};
		var task = new StartBuiltinEngineTask(null, (files, bytes) -> true,
			(consent, progress, cancelled) -> {
				assertFalse(progress.keepPartialDownloadOnCancel());
				progress.launcherStarted(launcher, root.resolve("unused"));
				monitor.cancel();
				assertTrue(cancelled.getAsBoolean());
				assertTrue(Thread.currentThread().isInterrupted());
				throw new CancellationException();
			});
		task.monitoredRun(monitor);
		assertTrue(monitor.isCancelled());
		assertNull(task.result());
		assertNull(task.failure());
		assertFalse(Thread.currentThread().isInterrupted());
	}

	@Test
	void callbackRacingCancellationCannotInterruptTheNextTask() {
		class RacingMonitor extends TaskMonitorAdapter {
			@Override
			public void removeCancelledListener(CancelledListener listener) {
				super.removeCancelledListener(listener);
				listener.cancelled();
			}
		}
		var task = new StartBuiltinEngineTask(null, (files, total) -> true,
			(consent, progress, cancelled) -> null);
		try {
			task.monitoredRun(new RacingMonitor());
			assertFalse(Thread.currentThread().isInterrupted());
			assertNull(task.result());
		}
		finally {
			Thread.interrupted();
		}
	}

	@Test
	void builtinModeHidesCredentialDetailsAndKeepsAnErrorWithoutAMessageUseful() throws Exception {
		assertStatus(new IOException("Check https://user:secret@mirror.example/model"),
			"Built-in engine check failed: Check https://mirror.example/model");
		assertStatus(new IllegalStateException(), "Built-in engine check failed: IllegalStateException");
	}

	@Test
	void builtinModeDisplaysTheIdentityRefusalWithoutAGenericError() throws Exception {
		String reason = "This database requires the published embedding model.";
		assertStatus(new IdentityRefusedException(new IdentityDecision(false, false,
			IdentityDecision.Severity.WARNING, reason, null, null)), reason);
	}

	@Test
	void builtinModeReportsWhetherTheDeviceWasNamed() throws Exception {
		var expectedByDevice = Map.of(
			"unknown", "Built-in engine ready (device not reported).",
			"CPU", "Built-in engine ready on CPU.",
			"MTL0: Apple Silicon", "Built-in engine ready on MTL0: Apple Silicon.",
			"CUDA0: Stub GPU", "Built-in engine ready on CUDA0: Stub GPU.");
		SwingUtilities.invokeAndWait(() -> expectedByDevice.forEach((device, expected) -> {
			var endpoint = new EngineEndpoint(null, null, device, null, null, null);
			var verified = new VerifiedEngine(endpoint, null, null, "");
			var task = new StartBuiltinEngineTask(null, (files, total) -> true,
				(consent, progress, cancelled) -> verified);
			var status = new JTextArea();
			var gate = new CheckOutcomeGate(() -> true, () -> "ebsim-builtin:");
			assertNotNull(EmbeddingBSimPlugin.runBuiltinEngine(gate, status, task,
				() -> task.monitoredRun(new TaskMonitorAdapter()), message -> fail(message)));
			assertEquals(expected, status.getText());
		}));
	}

	@Test
	void builtinSelectionRetainsPreviousRemoteUrlOrUsesTheProjectServer() {
		String builtin = "ebsim-builtin:F16/c32768";
		String prior = "https://previous.example/v1/models";
		String project = "https://project.example/v1/models";
		assertEquals(prior, EmbeddingBSimPlugin.remoteServerSuggestion(builtin, prior, project));
		assertEquals(project, EmbeddingBSimPlugin.remoteServerSuggestion(builtin, "", project));
		assertEquals(project, EmbeddingBSimPlugin.remoteServerSuggestion(project, prior, ""));
	}

	@Test
	void startupFailureKeepsItsCauseForTheCaller() {
		var failure = new IOException("fixture");
		var task = new StartBuiltinEngineTask(null, (files, total) -> true,
			(consent, progress, cancelled) -> { throw failure; });
		task.monitoredRun(new TaskMonitorAdapter());
		assertSame(failure, task.failure());
		assertNull(task.result());
	}

	@Test
	void acceptedConfigurationWritesOffSwingAndAClosedGateRefusesWrites() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var gate = new CheckOutcomeGate(() -> true, () -> "ebsim-builtin:");
			AtomicBoolean wrote = new AtomicBoolean();
			AtomicBoolean accepted = new AtomicBoolean();
			EmbeddingBSimPlugin.saveBuiltinConfiguration(null, gate, () -> {
				assertFalse(SwingUtilities.isEventDispatchThread());
				wrote.set(true);
			}, () -> accepted.set(true), error -> fail(error));
			assertTrue(wrote.get());
			assertTrue(accepted.get());
			gate.cancel();
			EmbeddingBSimPlugin.saveBuiltinConfiguration(null, gate, () -> fail("write"),
				() -> fail("accepted"), error -> fail(error));
		});
	}

	private static void assertStatus(Exception failure, String expected) throws Exception {
		var task = new StartBuiltinEngineTask(null, (files, total) -> true,
			(consent, progress, cancelled) -> {
				if (failure instanceof RuntimeException runtime) {
					throw runtime;
				}
				throw (IOException) failure;
			});
		SwingUtilities.invokeAndWait(() -> {
			var status = new JTextArea();
			var gate = new CheckOutcomeGate(() -> true, () -> "ebsim-builtin:");
			assertNull(EmbeddingBSimPlugin.runBuiltinEngine(gate, status, task,
				() -> task.monitoredRun(new TaskMonitorAdapter()), message -> {
					assertFalse(failure instanceof IdentityRefusedException);
					assertEquals(expected, message);
				}));
			assertEquals(expected, status.getText());
		});
	}
}
