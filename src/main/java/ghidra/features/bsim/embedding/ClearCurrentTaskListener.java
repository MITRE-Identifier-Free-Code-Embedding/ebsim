package ghidra.features.bsim.embedding;

import ghidra.util.task.Task;
import ghidra.util.task.TaskListener;

final class ClearCurrentTaskListener implements TaskListener {

	private final EmbeddingBSimPlugin plugin;

	ClearCurrentTaskListener(EmbeddingBSimPlugin plugin) {
		this.plugin = plugin;
	}

	@Override
	public void taskCompleted(Task task) {
		plugin.currentTask = null;
	}

	@Override
	public void taskCancelled(Task task) {
		plugin.currentTask = null;
	}
}
