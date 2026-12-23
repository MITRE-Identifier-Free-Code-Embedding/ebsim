package ghidra.features.bsim.embedding.naming;

import java.awt.Component;
import java.util.Objects;

import ghidra.util.Swing;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.CancelledListener;
import ghidra.util.task.Task;
import ghidra.util.task.TaskLauncher;
import ghidra.util.task.TaskMonitor;
import utility.function.ExceptionalFunction;

/** Keeps CodeBrowser edits out of the short, exclusive write phase. */
public final class StoredMatchWriteTask<T> extends Task {
	private final TaskMonitor caller;
	private final ExceptionalFunction<TaskMonitor, T, CancelledException> write;
	private T result;
	private Exception failure;

	private StoredMatchWriteTask(String title, TaskMonitor caller,
			ExceptionalFunction<TaskMonitor, T, CancelledException> write) {
		super(title, true, true, true);
		this.caller = caller;
		this.write = write;
	}

	public static <T> T run(Component parent, String title, TaskMonitor caller,
			ExceptionalFunction<TaskMonitor, T, CancelledException> write) throws CancelledException {
		caller.checkCancelled();
		var task = new StoredMatchWriteTask<>(title, caller, write);
		// Enter Ghidra's modal event loop before dispatching any more CodeBrowser input.
		// The task worker owns the transaction and the event loop keeps painting and processing.
		Swing.runNow(() -> new TaskLauncher(task, parent, 0));
		if (task.failure instanceof CancelledException cancelled) {
			throw cancelled;
		}
		if (task.failure instanceof RuntimeException runtime) {
			throw runtime;
		}
		return Objects.requireNonNull(task.result, "Stored match write did not complete");
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		CancelledListener cancelWrite = monitor::cancel;
		caller.addCancelledListener(cancelWrite);
		try {
			caller.checkCancelled();
			result = write.apply(monitor);
		}
		catch (CancelledException e) {
			failure = e;
			throw e;
		}
		catch (RuntimeException e) {
			failure = e;
		}
		finally {
			caller.removeCancelledListener(cancelWrite);
		}
	}
}
