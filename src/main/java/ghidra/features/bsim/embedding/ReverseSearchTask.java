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

final class ReverseSearchTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final Program program;
	private final EmbeddingDatabaseConfig config;

	ReverseSearchTask(EmbeddingBSimPlugin plugin, Program program, EmbeddingDatabaseConfig config) {
		super("Embedding BSim Reverse Search", true, true, false);
		this.plugin = plugin;
		this.program = program;
		this.config = config;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		try {
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			List<StoredFunctionPreview> allPreviews =
				store.previewStoredFunctions(monitor);
			if (allPreviews.isEmpty()) {
				SwingUtilities.invokeLater(() -> Msg.showInfo(this, plugin.getTool().getToolFrame(),
					"Embedding BSim Reverse Search",
					"The configured embedding database has no stored functions."));
				return;
			}
			String currentProgramExecutableMd5 = program == null ? "" :
				FunctionPayloadExtractor.executableMd5(program);
			Map<StoredFunctionPreviewKey, StoredFunctionPreview> topMatchCache;
			try (StoredFunctionTopMatchResolver topMatchResolver =
				store.createTopMatchResolver(monitor)) {
				topMatchCache = plugin.computeTopMatchPreviewCache(allPreviews, topMatchResolver,
					program != null, currentProgramExecutableMd5, monitor);
			}
			SwingUtilities.invokeAndWait(() -> {
				StoredFunctionPickerDialog.showWindow(plugin.getTool().getToolFrame(), allPreviews,
					program != null, currentProgramExecutableMd5,
					topMatchCache, config.directory().toAbsolutePath().toString(),
					selection -> plugin.reverseSearchSelectedStoredFunction(program, config, selection));
			});
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, plugin.getTool().getToolFrame(),
				"Embedding BSim Reverse Search Error", "Unable to reverse search embedding database",
				e));
		}
	}
}
