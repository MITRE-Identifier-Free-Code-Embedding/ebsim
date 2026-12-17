package ghidra.features.bsim.embedding;

import java.util.List;

import javax.swing.SwingUtilities;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.identity.IdentityGuard;
import ghidra.features.bsim.embedding.identity.IdentityReport;
import ghidra.features.bsim.embedding.program.FunctionPayloadExtractor;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.EmbeddingDatabaseStatusDialog;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;

final class DatabaseStatusTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final EmbeddingDatabaseConfig config;
	private final Program program;
	private final ProjectDefaultDatabaseSpec projectDefault;

	DatabaseStatusTask(EmbeddingBSimPlugin plugin, EmbeddingDatabaseConfig config, Program program,
			ProjectDefaultDatabaseSpec projectDefault) {
		super("Embedding BSim Database Status", true, true, false);
		this.plugin = plugin;
		this.config = config;
		this.program = program;
		this.projectDefault = projectDefault;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		try {
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			List<EmbeddingDataSource> sources = store.listDataSources(monitor);
			IdentityReport identity = IdentityGuard.report(config, monitor);
			String programName = program == null ? "" : program.getName();
			String programMd5 = program == null ? "" :
				FunctionPayloadExtractor.executableMd5(program);
			monitor.checkCancelled();
			SwingUtilities.invokeLater(() -> EmbeddingDatabaseStatusDialog.showDialog(
				plugin.getTool().getToolFrame(), config, projectDefault, sources, programName,
				programMd5, identity, scope -> plugin.rebuildVectors(config, scope),
				plugin::showBuiltinEngine));
			plugin.offerReembed(config, identity, monitor);
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, plugin.getTool().getToolFrame(),
				"Embedding BSim Database Status Error",
				"Unable to inspect embedding database", e));
		}
	}
}
