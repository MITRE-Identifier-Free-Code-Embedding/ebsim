package ghidra.features.bsim.embedding;

import java.awt.Component;
import java.io.IOException;
import java.nio.file.Path;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.VerifiedEngine;
import ghidra.features.bsim.embedding.engine.DownloadConsent;
import ghidra.features.bsim.embedding.engine.EngineSettings;
import ghidra.features.bsim.embedding.engine.ProgressListener;
import ghidra.features.bsim.embedding.identity.IdentityGuard.PreparedConfiguration;
import ghidra.features.bsim.embedding.ui.ConsentText;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.CancelledListener;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;

/** Starts and checks the built-in engine, leaving database writes to the dialog. */
final class StartBuiltinEngineTask extends Task {
	record Result(VerifiedEngine verified, PreparedConfiguration configuration) {}

	@FunctionalInterface
	interface Startup {
		VerifiedEngine start(DownloadConsent consent, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException;
	}

	@FunctionalInterface
	private interface ConsentPrompt {
		DownloadConsent forMonitor(TaskMonitor monitor);
	}

	private final ConsentPrompt prompt;
	private final Startup startup;
	private final Path directory;
	private volatile Result result;
	private volatile Exception failure;

	StartBuiltinEngineTask(Component parent, Path directory) {
		this(directory, monitor -> (files, bytes) ->
			ConsentText.confirmDownload(parent, monitor, files, bytes), BuiltinEngineResolver::resolveDefault);
	}

	static StartBuiltinEngineTask forSetupGuide(Component parent, Path localFolder) {
		return new StartBuiltinEngineTask(null, monitor -> (files, bytes) ->
			ConsentText.confirmDownload(parent, monitor, files, bytes), (consent, progress, cancelled) -> {
				if (localFolder != null) {
					EngineSettings.saveLocalFolder(localFolder);
				}
				return BuiltinEngineResolver.checkDefault(consent, progress, cancelled);
			});
	}

	StartBuiltinEngineTask(Path directory, DownloadConsent consent, Startup startup) {
		this(directory, monitor -> consent, startup);
	}

	private StartBuiltinEngineTask(Path directory, ConsentPrompt prompt, Startup startup) {
		super("Start Built-in Engine", true, true, true, true);
		this.directory = directory;
		this.prompt = prompt;
		this.startup = startup;
	}

	@Override
	public void run(TaskMonitor monitor) {
		// Interrupt blocking health and fingerprint requests as well as polling for cancellation.
		boolean interruptedOnEntry = Thread.currentThread().isInterrupted();
		var interrupt = new CancellationInterrupt(Thread.currentThread());
		var progress = new MonitorProgress(monitor);
		boolean aborted = false;
		monitor.addCancelledListener(interrupt);
		try {
			monitor.checkCancelled();
			monitor.setMessage("Checking built-in engine files...");
			DownloadConsent consent = prompt.forMonitor(monitor);
			VerifiedEngine verified = startup.start((files, bytes) -> {
				if (!consent.confirm(files, bytes)) {
					throw new CancellationException();
				}
				return true;
			}, progress, monitor::isCancelled);
			PreparedConfiguration configuration = directory == null ? null :
				EmbeddingDatabaseConfigService.prepareBuiltin(directory, verified);
			monitor.checkCancelled();
			result = new Result(verified, configuration);
		}
		catch (CancelledException | CancellationException e) {
			aborted = true;
		}
		catch (IOException | RuntimeException e) {
			if (!monitor.isCancelled()) {
				failure = e;
			}
		}
		finally {
			monitor.removeCancelledListener(interrupt);
			boolean cancelled = interrupt.detach() || monitor.isCancelled() || aborted;
			Thread.interrupted();
			if (cancelled) {
				result = null;
				failure = null;
			}
			if (interruptedOnEntry) {
				Thread.currentThread().interrupt();
			}
		}
	}

	private static final class CancellationInterrupt implements CancelledListener {
		private Thread worker;
		private boolean delivered;

		CancellationInterrupt(Thread worker) {
			this.worker = worker;
		}

		@Override
		public synchronized void cancelled() {
			if (worker != null) {
				delivered = true;
				worker.interrupt();
			}
		}

		synchronized boolean detach() {
			worker = null;
			return delivered;
		}
	}

	Result result() {
		return isCancelled() ? null : result;
	}

	Exception failure() {
		return isCancelled() ? null : failure;
	}

	private static final class MonitorProgress implements ProgressListener {
		private final TaskMonitor monitor;
		private String downloading;

		MonitorProgress(TaskMonitor monitor) {
			this.monitor = monitor;
			monitor.setIndeterminate(true);
		}

		@Override
		public void progress(String fileName, long done, long total) {
			if (!fileName.equals(downloading)) {
				downloading = fileName;
				monitor.initialize(total, "Downloading " + fileName);
				monitor.setIndeterminate(false);
			}
			monitor.setProgress(done);
		}

		@Override
		public void unpacking() {
			phase("Unpacking the built-in engine...");
		}

		@Override
		public void starting() {
			phase("Starting the built-in engine...");
		}

		@Override
		public void fingerprinting() {
			phase("Checking the model fingerprint...");
		}

		@Override
		public boolean keepPartialDownloadOnCancel() {
			return false;
		}

		private void phase(String message) {
			downloading = null;
			monitor.setIndeterminate(true);
			monitor.setMessage(message);
		}
	}
}
