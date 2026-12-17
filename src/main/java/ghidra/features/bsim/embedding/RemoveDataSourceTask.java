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

final class RemoveDataSourceTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final EmbeddingDatabaseConfig config;

	RemoveDataSourceTask(EmbeddingBSimPlugin plugin, EmbeddingDatabaseConfig config) {
		super("Embedding BSim Remove Data Source", true, true, false);
		this.plugin = plugin;
		this.config = config;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		try {
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			List<EmbeddingDataSource> sources = store.listDataSources(monitor);
			if (sources.isEmpty()) {
				SwingUtilities.invokeLater(() -> Msg.showInfo(this, plugin.getTool().getToolFrame(),
					"Embedding BSim Remove Data Source",
					"The configured embedding database has no removable data sources."));
				return;
			}
			EmbeddingDataSource[] selected = new EmbeddingDataSource[1];
			boolean[] confirmed = new boolean[1];
			SwingUtilities.invokeAndWait(() -> {
				selected[0] = plugin.askForDataSourceToRemove(sources);
				confirmed[0] = selected[0] != null && plugin.confirmRemoveDataSource(selected[0]);
			});
				if (!confirmed[0]) {
					return;
				}
				int removed = store.removeDataSource(selected[0], monitor);
				plugin.clearHoverMatchCache();
				SwingUtilities.invokeLater(() -> Msg.showInfo(this, plugin.getTool().getToolFrame(),
					"Embedding BSim Remove Data Source",
				"Removed " + removed + " functions from:\n" +
					selected[0].displayName() +
					"\n\nThe vector search cache will be rebuilt on next search."));
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, plugin.getTool().getToolFrame(),
				"Embedding BSim Remove Data Source Error",
				"Unable to remove embedding data source", e));
		}
	}
}
