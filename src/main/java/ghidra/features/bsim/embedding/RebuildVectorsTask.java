package ghidra.features.bsim.embedding;

import java.awt.Component;
import java.io.IOException;

import javax.swing.SwingUtilities;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.store.DatabaseWriteLock;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.features.bsim.embedding.ui.IdentityText;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;

final class RebuildVectorsTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final EmbeddingDatabaseConfig config;
	private final RebuildScope scope;
	private final boolean confirm;

	RebuildVectorsTask(EmbeddingBSimPlugin plugin, EmbeddingDatabaseConfig config,
			RebuildScope scope, boolean confirm) {
		super(scope == RebuildScope.ALL_ROWS ? "Rebuild Vectors" : "Re-embed Stored Functions",
			true, true, false);
		this.plugin = plugin;
		this.config = config;
		this.scope = scope;
		this.confirm = confirm;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		Component frame = plugin.getTool().getToolFrame();
		try {
			DatabaseWriteLock.refuseWhileHeld(config.directory());
			monitor.setMessage("Preparing to re-embed stored functions");
			ModelServerEmbeddingProvider provider = plugin.createEmbeddingProvider(config);
			IdentityConsent consent = IdentityText.askOnSwing(frame, monitor);
			if (confirm && !IdentityText.confirmOnSwing(frame, getTaskTitle(),
				confirmation(provider, monitor), monitor)) {
				monitor.checkCancelled();
				return;
			}
			monitor.checkCancelled();
			RebuildResult result = scope == RebuildScope.ALL_ROWS
				? VectorRebuilder.rebuild(config, provider, consent, monitor)
				: VectorRebuilder.reembedDiffering(config, provider, consent, monitor);
			plugin.clearHoverMatchCache();
			SwingUtilities.invokeLater(() -> Msg.showInfo(this, frame, getTaskTitle(),
				successMessage(result)));
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (IdentityRefusedException e) {
			monitor.checkCancelled();
			SwingUtilities.invokeLater(() -> Msg.showError(this, frame, getTaskTitle(),
				e.decision().message()));
		}
		catch (Exception e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, frame, getTaskTitle(),
				"Unable to re-embed stored functions. " + e.getMessage(), e));
		}
	}

	private String confirmation(ModelServerEmbeddingProvider provider, TaskMonitor monitor)
			throws IOException, CancelledException {
		String server = IdentityGuard.describe(provider);
		if (scope == RebuildScope.ALL_ROWS) {
			int rows = LocalEmbeddingBsimStore.scanStoredBodies(config.directory(), monitor).rows();
			monitor.checkCancelled();
			return "Rebuild vectors re-embeds all " + rows + " stored functions with " + server +
				". The database stays searchable and is replaced only when the rebuild finishes. " +
				"Continue?";
		}
		DatabaseIdentity identity = DatabaseIdentityFile.readScanning(config.directory(), monitor);
		if (identity.kind() != DatabaseIdentity.Kind.LEGACY_DIFFERING) {
			throw new IOException(VectorRebuilder.NOTHING_TO_REEMBED);
		}
		monitor.checkCancelled();
		return "Re-embed the " + identity.scan().differing() +
			" stored functions that need it with " + server +
			". Every other function is left as is, and the database stays searchable until the " +
			"file is replaced. Continue?";
	}

	private static String successMessage(RebuildResult result) {
		String summary = result.scope() == RebuildScope.ALL_ROWS
			? "Rebuilt " + result.reembedded() + " functions."
			: "Re-embedded " + result.reembedded() + " functions. Adding functions is allowed again.";
		String message = summary +
			" The previous file is kept as functions.tsv.before-rebuild until you delete it from " +
			"the status dialog.\nBackup: " + result.backup() +
			"\nInputs cut to fit the server: " + result.cutInputs();
		return result.nameNote() == null ? message : message + "\n" + result.nameNote();
	}
}
