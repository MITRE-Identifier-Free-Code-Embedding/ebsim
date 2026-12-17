package ghidra.features.bsim.embedding;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;

import java.util.*;

import javax.swing.SwingUtilities;

import ghidra.program.model.listing.*;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;

final class StoredFunctionReverseQueryTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final Program program;
	private final EmbeddingDatabaseConfig config;
	private final StoredFunctionPickerDialog.Selection selection;

	StoredFunctionReverseQueryTask(EmbeddingBSimPlugin plugin, Program program,
			EmbeddingDatabaseConfig config, StoredFunctionPickerDialog.Selection selection) {
		super("Embedding BSim Reverse Search Query", true, true, false);
		this.plugin = plugin;
		this.program = program;
		this.config = config;
		this.selection = selection;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		try {
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			BsimLikeResponse response = store.queryStoredFunction(selection.function().stableId(),
				EmbeddingBSimPlugin.DEFAULT_MAX_MATCHES, selection.matchSpec(), monitor);
			if (response.totalmatch() == 0) {
				SwingUtilities.invokeLater(() -> Msg.showInfo(this, plugin.getTool().getToolFrame(),
					"Embedding BSim Reverse Search",
					"No stored matches were found for the selected scope."));
				return;
			}
			SwingUtilities.invokeLater(() -> {
				EmbeddingBSimResultsProvider provider =
					new EmbeddingBSimResultsProvider(plugin, program,
						config, response, "Embedding BSim Reverse Search", "Embedding Reverse");
				plugin.providers.add(provider);
			});
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, plugin.getTool().getToolFrame(),
				"Embedding BSim Reverse Search Error", "Unable to reverse search stored function",
				e));
		}
	}
}
