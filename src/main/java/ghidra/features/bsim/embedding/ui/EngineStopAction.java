package ghidra.features.bsim.embedding.ui;

import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.IntSupplier;

import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import javax.swing.Timer;

import ghidra.features.bsim.embedding.engine.EngineCache;
import ghidra.features.bsim.embedding.engine.EngineStop;

/** EDT state for modal consent and feedback, with a worker dedicated to each accepted request. */
final class EngineStopAction implements AutoCloseable {
	private static final long OBSERVATION_INTERVAL_MILLIS = 250;
	record Selection(EngineCache cache, EngineStop.Target target) {
		void confirm(IntSupplier prompt, BooleanSupplier displayable, Consumer<Selection> submit) {
			if (prompt.getAsInt() == JOptionPane.OK_OPTION && displayable.getAsBoolean()) {
				submit.accept(this);
			}
		}
	}

	enum Outcome { CONFIRMED, UNCONFIRMED, STALE, FAILED }

	private final Timer deadline;
	private final Consumer<Outcome> completed;
	private final Function<Selection, EngineStop.Observation> observe;
	private Selection pending;
	private Thread observationWorker;
	private boolean refreshRequired;

	EngineStopAction(int deadlineMillis, Consumer<Outcome> completed) {
		this(deadlineMillis, completed, selection -> EngineStop.observe(selection.cache(), selection.target()));
	}

	EngineStopAction(int deadlineMillis, Consumer<Outcome> completed,
			Function<Selection, EngineStop.Observation> observe) {
		this.completed = completed;
		this.observe = observe;
		deadline = new Timer(deadlineMillis, event -> {
			if (pending != null) {
				finish(Outcome.UNCONFIRMED);
			}
		});
		deadline.setRepeats(false);
	}

	Selection pending() {
		return pending;
	}

	boolean blocksRequest() {
		return pending != null || refreshRequired;
	}

	void refreshed() {
		refreshRequired = false;
	}

	void submitted(Selection selection, EngineStop.Result result) {
		if (result == EngineStop.Result.REQUESTED) {
			requested(selection);
		}
		else {
			finish(Outcome.STALE);
		}
	}

	void failed() {
		finish(Outcome.FAILED);
	}

	void requested(Selection selection) {
		close();
		pending = selection;
		deadline.restart();
		observationWorker = Thread.ofVirtual().name("engine-stop-observation")
			.start(() -> awaitConfirmation(selection));
	}

	private void awaitConfirmation(Selection selection) {
		Thread worker = Thread.currentThread();
		try {
			while (!worker.isInterrupted()) {
				var observation = observe.apply(selection);
				if (observation == EngineStop.Observation.CONFIRMED) {
					SwingUtilities.invokeLater(() -> {
						if (observationWorker == worker) {
							observed(selection, observation);
						}
					});
					return;
				}
				Thread.sleep(OBSERVATION_INTERVAL_MILLIS);
			}
		}
		catch (InterruptedException e) {
			worker.interrupt();
		}
	}

	void observed(Selection selection, EngineStop.Observation observation) {
		if (pending != null && pending == selection && observation == EngineStop.Observation.CONFIRMED) {
			finish(Outcome.CONFIRMED);
		}
	}

	private void finish(Outcome outcome) {
		close();
		refreshRequired = true;
		completed.accept(outcome);
	}

	@Override
	public void close() {
		deadline.stop();
		if (observationWorker != null) {
			observationWorker.interrupt();
			observationWorker = null;
		}
		pending = null;
		refreshRequired = false;
	}
}
