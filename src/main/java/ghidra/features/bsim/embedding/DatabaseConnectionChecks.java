package ghidra.features.bsim.embedding;

import java.awt.Component;
import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;

import javax.swing.JButton;
import javax.swing.JTextArea;
import javax.swing.SwingWorker;

import ghidra.features.bsim.embedding.identity.FingerprintChecker;
import ghidra.features.bsim.embedding.identity.FingerprintManifest;
import ghidra.features.bsim.embedding.identity.FingerprintResult;
import ghidra.features.bsim.embedding.model.EmbeddingServerMetadata;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.model.ServerCheckException;
import ghidra.features.bsim.embedding.ui.CheckOutcomeGate;
import ghidra.features.bsim.embedding.ui.ServerCheckDialog;
import ghidra.features.bsim.embedding.ui.ServerCheckStatus;
import ghidra.features.bsim.embedding.ui.ServerCheckStatus.Retry;
import ghidra.features.bsim.embedding.ui.ServerConnectionPanel;
import ghidra.util.Msg;

/** Connection checks and status presentation shared by Configure Database and the setup wizard. */
final class DatabaseConnectionChecks {

	private DatabaseConnectionChecks() {
	}

	record RemoteResult(EmbeddingServerMetadata metadata, ModelServerEmbeddingProvider provider,
			FingerprintManifest manifest, FingerprintResult fingerprint) {
		String dimensionProblem() {
			return probeDimensionProblem(metadata.dimension(), fingerprint);
		}
	}

	/** The discovery request and every fingerprint probe must agree on the embedding width. */
	static String probeDimensionProblem(int discovered, FingerprintResult fingerprint) {
		if (fingerprint.verdict() == FingerprintResult.Verdict.CHECK_FAILED) {
			return null;
		}
		float[][] vectors = fingerprint.serverVectors();
		if (vectors == null || vectors.length == 0) {
			return "The fingerprint check returned no probe vectors. Check the server again.";
		}
		for (float[] vector : vectors) {
			int width = vector == null ? 0 : vector.length;
			if (width != discovered) {
				return "Server discovery returned " + discovered + " dimensions, but the fingerprint returned " +
					width + ". Check the server's embedding model and run the check again.";
			}
		}
		return null;
	}

	static RemoteResult identifyServer(String address, String model, ServerAuth auth)
			throws IOException, InterruptedException {
		EmbeddingServerMetadata metadata = ModelServerEmbeddingProvider.discover(address, model, auth);
		ModelServerEmbeddingProvider provider = new ModelServerEmbeddingProvider(
			metadata.serverAddress(), metadata.modelId(), metadata.dimension(), auth);
		FingerprintManifest manifest = null;
		FingerprintResult fingerprint;
		try {
			manifest = FingerprintManifest.shipped();
			fingerprint = FingerprintChecker.checkCached(provider, manifest, null);
		}
		catch (FingerprintManifest.FingerprintUnavailableException e) {
			fingerprint = new FingerprintResult(FingerprintResult.Verdict.CHECK_FAILED,
				Double.NaN, e.getMessage(), null, null);
		}
		var result = new RemoteResult(metadata, provider, manifest, fingerprint);
		if (result.dimensionProblem() != null) {
			FingerprintChecker.forget(provider);
		}
		return result;
	}

	/** The normalized server URI, or null after telling the user what is wrong with the fields. */
	static URI checkedServerUri(Component parent, String address, ServerConnectionPanel connection) {
		String problem = connection.envVarProblem();
		if (problem == null) {
			problem = connection.keyProblem();
		}
		if (problem != null) {
			Msg.showInfo(DatabaseConnectionChecks.class, parent, "Embedding BSim Database", problem);
			return null;
		}
		try {
			return ModelServerEmbeddingProvider.normalizeModelsUri(address);
		}
		catch (IllegalArgumentException e) {
			Msg.showInfo(DatabaseConnectionChecks.class, parent, "Embedding BSim Database",
				"The embedding server address is not a valid URL.");
			return null;
		}
	}

	/** Reports when an environment variable would override the typed key for this server. */
	static boolean typedKeyNotUsed(Component parent, JTextArea status,
			ServerConnectionPanel.Snapshot snapshot, URI uri) {
		String message = snapshot.typedKeyNotUsed(uri, System::getenv);
		if (message == null) {
			return false;
		}
		status.setText(ServerCheckStatus.TYPED_KEY_NOT_USED);
		Msg.showInfo(DatabaseConnectionChecks.class, parent, "Embedding BSim Database", message);
		return true;
	}

	/**
	 * Starts a check on a background thread and reports its outcome on the Swing thread while
	 * the gate and credentials still accept it. A caller managing its own buttons can pass an
	 * empty list.
	 */
	static SwingWorker<RemoteResult, Void> runRemote(Component parent, CheckOutcomeGate gate,
			JTextArea status, ServerConnectionPanel connection, List<JButton> buttons, String address,
			ServerConnectionPanel.Snapshot snapshot, Callable<RemoteResult> check,
			Consumer<RemoteResult> onSuccess, boolean fromOk) {
		return runRemote(parent, gate, status, connection, buttons, address, snapshot, check,
			onSuccess, fromOk, Retry.CONFIGURE_DATABASE, () -> {});
	}

	static SwingWorker<RemoteResult, Void> runRemote(Component parent, CheckOutcomeGate gate,
			JTextArea status, ServerConnectionPanel connection, List<JButton> buttons, String address,
			ServerConnectionPanel.Snapshot snapshot, Callable<RemoteResult> check,
			Consumer<RemoteResult> onSuccess, boolean fromOk, Retry retry, Runnable onCompletion) {
		buttons.forEach(b -> b.setEnabled(false));
		status.setText(ServerCheckStatus.CHECKING);
		var worker = new SwingWorker<RemoteResult, Void>() {
			@Override
			protected RemoteResult doInBackground() throws Exception {
				return check.call();
			}

			@Override
			protected void done() {
				try {
					if (isCancelled() || !gate.accepts(address)) {
						return;
					}
					if (!snapshot.isCurrent()) {
						status.setText(retry.authChanged());
						return;
					}
					RemoteResult checked = get();
					String dimensionProblem = checked.dimensionProblem();
					if (dimensionProblem != null) {
						status.setText(dimensionProblem);
						return;
					}
					connection.showVerified(checked.metadata());
					ServerCheckStatus.showSuccess(status, checked.metadata(), checked.fingerprint(),
						() -> onSuccess.accept(checked));
				}
				catch (CancellationException e) {
					// Cancellation can also arrive between the gate check and get().
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					status.setText("Server check interrupted");
				}
				catch (ExecutionException e) {
					showServerCheckFailure(parent, status, connection, e.getCause(), fromOk, retry);
				}
				finally {
					buttons.forEach(b -> b.setEnabled(true));
					onCompletion.run();
				}
			}
		};
		worker.execute();
		return worker;
	}

	private static void showServerCheckFailure(Component parent, JTextArea status,
			ServerConnectionPanel connection, Throwable cause, boolean fromOk, Retry retry) {
		if (cause instanceof ServerCheckException sce) {
			if (connection.offerModels(sce)) {
				status.setText(retry.chooseModel(sce.offeredModels().size()));
				return;
			}
			Msg.error(DatabaseConnectionChecks.class, sce.getMessage(), sce);
			status.setText(ServerCheckStatus.failure(sce));
			ServerCheckDialog.showFailure(parent, sce);
			return;
		}
		status.setText(ServerCheckStatus.unexpectedFailure(cause));
		if (fromOk) {
			Msg.showError(DatabaseConnectionChecks.class, parent, "Embedding BSim Configuration Error",
				"Unable to discover embedding model or dimension.", cause);
		}
		else {
			Msg.error(DatabaseConnectionChecks.class, ServerCheckStatus.unexpectedFailure(cause), cause);
		}
	}

	static String builtinStatus(StartBuiltinEngineTask.Result result) {
		var verified = result.verified();
		String device = verified.endpoint().device();
		String ready = "unknown".equals(device) ? "Built-in engine ready (device not reported)."
			: "Built-in engine ready on " + device + ".";
		return verified.fallbackReason().isBlank() ? ready : ready + "\n" + verified.fallbackReason();
	}
}
