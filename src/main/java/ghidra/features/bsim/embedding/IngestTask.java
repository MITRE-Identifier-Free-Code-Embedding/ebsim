package ghidra.features.bsim.embedding;

import java.awt.Component;

import javax.swing.SwingUtilities;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.identity.IdentityRefusedException;
import ghidra.features.bsim.embedding.program.ProgramEmbeddingService;
import ghidra.features.bsim.embedding.program.ProgramIngestResult;
import ghidra.features.bsim.embedding.ui.IdentityText;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;

final class IngestTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final Program program;
	private final EmbeddingDatabaseConfig config;

	IngestTask(EmbeddingBSimPlugin plugin, Program program, EmbeddingDatabaseConfig config) {
		super("Embedding BSim Ingest", true, true, false);
		this.plugin = plugin;
		this.program = program;
		this.config = config;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		Component frame = plugin.getTool().getToolFrame();
		try {
			ProgramIngestResult result = new ProgramEmbeddingService().ingestProgram(program,
				config, 0, IdentityText.askOnSwing(frame, monitor), monitor);
			plugin.clearHoverMatchCache();
			SwingUtilities.invokeLater(() -> Msg.showInfo(this, frame, "Embedding BSim Ingest",
				"Ingested " + result.ingestedFunctions() + " functions into:\n" +
					config.directory() + "\n\n" + result.identity().message() +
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
				"Embedding BSim Ingest Error", "Unable to ingest program", e));
		}
	}
}
