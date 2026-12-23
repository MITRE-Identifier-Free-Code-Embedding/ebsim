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

final class UndoSourceMatchNamesTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final ConfirmedSourceMatchUndo confirmed;

	UndoSourceMatchNamesTask(EmbeddingBSimPlugin plugin, ConfirmedSourceMatchUndo confirmed) {
		super("Embedding BSim Undo Stored Match Names", true, true, false);
		this.plugin = plugin;
		this.confirmed = confirmed;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		try {
			UndoApplyResult result = StoredMatchWriteTask.run(plugin.getTool().getToolFrame(),
				"Undoing Stored Match Names", monitor,
				writeMonitor -> new StoredMatchNameService().undoReviewedRenames(confirmed.program(),
					confirmed.batch(), writeMonitor));
			if (plugin.lastSourceMatchUndo == confirmed.batch()) {
				plugin.lastSourceMatchUndo = null;
			}
			plugin.clearHoverMatchCache();
			SwingUtilities.invokeLater(() -> Msg.showInfo(this, plugin.getTool().getToolFrame(),
				"Embedding BSim Undo Stored Match Names",
				"Restored " + result.restored() + " function names.\n" +
				"Skipped changed names: " + result.skippedChanged() + "\n" +
				"Failed restores: " + result.failed()));
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, plugin.getTool().getToolFrame(),
				"Embedding BSim Undo Stored Match Names Error",
				"Unable to undo stored match names", e));
		}
	}
}
