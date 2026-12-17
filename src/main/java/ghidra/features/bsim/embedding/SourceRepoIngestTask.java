package ghidra.features.bsim.embedding;

import java.awt.Component;

import javax.swing.SwingUtilities;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.identity.IdentityRefusedException;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.ui.IdentityText;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;

final class SourceRepoIngestTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final EmbeddingDatabaseConfig config;
	private final RepoIngestSource source;

	SourceRepoIngestTask(EmbeddingBSimPlugin plugin, EmbeddingDatabaseConfig config,
			RepoIngestSource source) {
		super("Embedding BSim Source Repo Ingest", true, true, false);
		this.plugin = plugin;
		this.config = config;
		this.source = source;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		Component frame = plugin.getTool().getToolFrame();
		try {
			RepoIngestResult result = new SourceRepoIngestService().ingest(
				new RepoIngestRequest(config, source), IdentityText.askOnSwing(frame, monitor), monitor);
			plugin.clearHoverMatchCache();
			int alreadyPresent = Math.max(0,
				result.extractedFunctions() - result.ingestedFunctions());
			SwingUtilities.invokeLater(() -> Msg.showInfo(this, frame,
				"Embedding BSim Source Ingest",
				"Processed source functions from " +
					result.repository() + "\n\n" +
					"Newly embedded this run: " + result.ingestedFunctions() + "\n" +
					"Already present in database: " + alreadyPresent + "\n" +
					"Extracted source functions: " + result.extractedFunctions() + "\n" +
					"Reference: " + result.reference() + "\n" +
					"Primary language: " + result.primaryLanguage() + "\n" +
					"Scanned files: " + result.scannedFiles() + "\n" +
					"Skipped files: " + result.skippedFiles() + "\n\n" + result.identity().message() +
					"\nInputs cut to fit the server: " + result.cutInputs()));
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (IdentityRefusedException e) {
			monitor.checkCancelled();
			plugin.showIngestRefusal(config, e, monitor);
		}
		catch (Exception e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, frame,
				"Embedding BSim Source Ingest Error", "Unable to ingest source repository", e));
		}
	}
}
