package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.awt.Component;
import java.awt.Container;
import java.awt.GraphicsEnvironment;
import java.awt.Toolkit;
import java.awt.Window;
import java.awt.event.WindowEvent;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.IntSupplier;

import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JOptionPane;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.Timer;

import org.junit.jupiter.api.Test;

import docking.DockingDialog;

import ghidra.features.bsim.embedding.engine.EngineCache;
import ghidra.features.bsim.embedding.engine.EngineStop;

class EngineStopActionTest {
	private static final int NATIVE_PROMPT_TIMEOUT_MILLIS = 3000;
	private static final EngineStopAction.Selection SELECTED = selection("first",
		"00000000-0000-0000-0000-000000000001");
	private static final EngineStopAction.Selection REPLACEMENT = selection("second",
		"00000000-0000-0000-0000-000000000002");

	@Test
	void dockingCallbacksRequireAnExplicitPrimaryAction() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			for (String primary : List.of("Stop", "Delete")) {
				var cancelled = new EngineConfirmation("Confirm", new JScrollPane(new JTextArea()), primary);
				assertTrue(cancelled.isModal());
				assertEquals("Cancel", cancelled.getDefaultButton().getText());
				assertSame(cancelled.getDefaultButton(), cancelled.getFocusComponent());
				assertEquals(JOptionPane.CLOSED_OPTION, cancelled.result());
				cancelled.cancelCallback();
				assertEquals(1, cancelled.result());

				var escaped = new EngineConfirmation("Confirm", new JScrollPane(new JTextArea()), primary);
				escaped.escapeCallback();
				assertEquals(1, escaped.result());

				var accepted = new EngineConfirmation("Confirm", new JScrollPane(new JTextArea()), primary);
				accepted.okCallback();
				assertEquals(JOptionPane.OK_OPTION, accepted.result());
			}
		});
	}

	@Test
	void nativeStopPromptDispatchesOnlyExplicitAcceptance() throws Exception {
		assumeFalse(GraphicsEnvironment.isHeadless(), "Native confirmation requires a display");
		SwingUtilities.invokeAndWait(() -> {
			var requests = new ArrayList<EngineStopAction.Selection>();
			var owner = new JDialog();
			try {
				String title = "Stop Built-in Engine";
				IntSupplier show = () -> BuiltinEngineDialog.showStopPrompt(owner, "Stop this engine.");
				SELECTED.confirm(() -> drivePrompt(owner, title, show, prompt -> button(prompt, "Cancel").doClick(0)),
					() -> true, requests::add);
				int choice = drivePrompt(owner, title, show, prompt -> {
					find(prompt, JTextArea.class).requestFocusInWindow();
					((EngineConfirmation) prompt.getDialogComponent()).escapeCallback();
					assertFalse(prompt.isDisplayable());
				});
				assertEquals(1, choice);
				SELECTED.confirm(() -> choice, () -> true, requests::add);
				assertTrue(requests.isEmpty());
				SELECTED.confirm(() -> drivePrompt(owner, title, show, prompt -> button(prompt, "Stop").doClick(0)),
					() -> true, requests::add);
				assertEquals(List.of(SELECTED), requests);
			}
			finally {
				owner.dispose();
			}
		});
	}

	@Test
	void nativeDeletePromptReturnsCancelForDockingEscapeAndWindowClose() throws Exception {
		assumeFalse(GraphicsEnvironment.isHeadless(), "Native confirmation requires a display");
		SwingUtilities.invokeAndWait(() -> {
			var owner = new JDialog();
			try {
				String title = "Delete Unused Engine Files";
				IntSupplier show = () -> BuiltinEngineDialog.showDeletePrompt(owner, "cached-artifact");
				assertEquals(1, drivePrompt(owner, title, show, prompt -> {
					find(prompt, JTextArea.class).requestFocusInWindow();
					((EngineConfirmation) prompt.getDialogComponent()).escapeCallback();
					assertFalse(prompt.isDisplayable());
				}));
				assertEquals(JOptionPane.OK_OPTION,
					drivePrompt(owner, title, show, prompt -> button(prompt, "Delete").doClick(0)));
				assertEquals(1, drivePrompt(owner, title, show,
					prompt -> prompt.dispatchEvent(new WindowEvent(prompt, WindowEvent.WINDOW_CLOSING))));
			}
			finally {
				owner.dispose();
			}
		});
	}

	private static int drivePrompt(Window owner, String title, IntSupplier show,
			java.util.function.Consumer<DockingDialog> interaction) {
		awaitPreviousPromptClosed(title);
		var failure = new AtomicReference<Throwable>();
		var timer = new Timer(50, event -> {
			for (var window : Window.getWindows()) {
				if (window instanceof DockingDialog prompt && prompt.isShowing() &&
						title.equals(prompt.getTitle())) {
					((Timer) event.getSource()).stop();
					try {
						assertTrue(hasOwner(prompt, owner), "Confirmation must belong to the requesting window");
						assertTrue(prompt.isModal());
						var cancel = button(prompt, "Cancel");
						assertNotNull(cancel);
						assertSame(cancel, prompt.getRootPane().getDefaultButton());
						interaction.accept(prompt);
					}
					catch (RuntimeException | AssertionError e) {
						failure.set(e);
					}
					finally {
						if (prompt.isShowing()) {
							prompt.dispose();
						}
					}
				}
			}
		});
		var timeout = new Timer(NATIVE_PROMPT_TIMEOUT_MILLIS, event -> {
			failure.set(new AssertionError("The native confirmation did not resolve."));
			for (var window : Window.getWindows()) {
				if (window instanceof JDialog prompt && title.equals(prompt.getTitle())) {
					prompt.dispose();
				}
			}
		});
		timeout.setRepeats(false);
		timer.start();
		timeout.start();
		int choice;
		try {
			choice = show.getAsInt();
		}
		finally {
			timer.stop();
			timeout.stop();
		}
		assertNull(failure.get(), () -> String.valueOf(failure.get()));
		return choice;
	}

	private static boolean hasOwner(Window window, Window expected) {
		for (Window owner = window.getOwner(); owner != null; owner = owner.getOwner()) {
			if (owner == expected) {
				return true;
			}
		}
		return false;
	}

	private static void awaitPreviousPromptClosed(String title) {
		// Drain native close events on the EDT before opening the next modal.
		var loop = Toolkit.getDefaultToolkit().getSystemEventQueue().createSecondaryLoop();
		long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(NATIVE_PROMPT_TIMEOUT_MILLIS);
		var timer = new Timer(25, event -> {
			if (!isPromptShowing(title) || System.nanoTime() - deadline >= 0) {
				loop.exit();
			}
		});
		timer.start();
		try {
			assertTrue(loop.enter(), "Could not wait for the previous confirmation to close");
		}
		finally {
			timer.stop();
		}
		assertFalse(isPromptShowing(title), () -> "Previous confirmation still showing: " + title);
	}

	private static boolean isPromptShowing(String title) {
		for (Window window : Window.getWindows()) {
			if (window instanceof JDialog prompt && prompt.isShowing() && title.equals(prompt.getTitle())) {
				return true;
			}
		}
		return false;
	}

	private static JButton button(Container root, String text) {
		for (Component child : root.getComponents()) {
			if (child instanceof JButton button && text.equals(button.getText())) {
				return button;
			}
			if (child instanceof Container nested) {
				JButton result = button(nested, text);
				if (result != null) {
					return result;
				}
			}
		}
		return null;
	}

	private static <T extends Component> T find(Container root, Class<T> type) {
		for (Component child : root.getComponents()) {
			if (type.isInstance(child)) {
				return type.cast(child);
			}
			if (child instanceof Container nested) {
				T result = find(nested, type);
				if (result != null) {
					return result;
				}
			}
		}
		return null;
	}

	@Test
	void cancellingOrClosingConfirmationQueuesNoRequest() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var requests = new ArrayList<EngineStopAction.Selection>();
			for (int choice : new int[] {
					JOptionPane.NO_OPTION, JOptionPane.CANCEL_OPTION, JOptionPane.CLOSED_OPTION }) {
				SELECTED.confirm(() -> choice, () -> true, requests::add);
			}
			SELECTED.confirm(() -> JOptionPane.OK_OPTION, () -> false, requests::add);
			assertTrue(requests.isEmpty());
		});
	}

	@Test
	void acceptingAfterTheSelectionChangesQueuesExactlyTheCapturedRequest() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var requests = new ArrayList<EngineStopAction.Selection>();
			var selected = new AtomicReference<>(SELECTED);
			selected.get().confirm(() -> {
				selected.set(REPLACEMENT);
				return JOptionPane.OK_OPTION;
			}, () -> true, requests::add);
			assertEquals(List.of(SELECTED), requests);
		});
	}

	@Test
	void deadlineFiresWithoutAStatusObservationAndIgnoresLateSuccess() throws Exception {
		var result = new CompletableFuture<EngineStopAction.Outcome>();
		var outcomes = new ArrayList<EngineStopAction.Outcome>();
		var action = new EngineStopAction(20, outcome -> {
			outcomes.add(outcome);
			result.complete(outcome);
		});
		SwingUtilities.invokeAndWait(() -> action.requested(SELECTED));
		assertEquals(EngineStopAction.Outcome.UNCONFIRMED, result.get(3, TimeUnit.SECONDS));
		SwingUtilities.invokeAndWait(() -> {
			action.observed(SELECTED, EngineStop.Observation.CONFIRMED);
			assertEquals(List.of(EngineStopAction.Outcome.UNCONFIRMED), outcomes);
			assertTrue(action.blocksRequest(), "An old scan must not authorize a retry");
			action.refreshed();
			assertFalse(action.blocksRequest());
		});
	}

	@Test
	void selectedGenerationConfirmsWhileInventoryIsBlocked() throws Exception {
		var inventoryStarted = new CountDownLatch(1);
		var releaseInventory = new CountDownLatch(1);
		var inventory = new SwingWorker<Void, Void>() {
			@Override
			protected Void doInBackground() throws InterruptedException {
				inventoryStarted.countDown();
				releaseInventory.await();
				return null;
			}
		};
		var observedTarget = new CompletableFuture<EngineStopAction.Selection>();
		var onEdt = new AtomicBoolean();
		var feedbackOnEdt = new AtomicBoolean();
		var confirmed = new AtomicBoolean();
		var result = new CompletableFuture<EngineStopAction.Outcome>();
		var action = new EngineStopAction(5000, outcome -> {
			feedbackOnEdt.set(SwingUtilities.isEventDispatchThread());
			result.complete(outcome);
		}, selection -> {
			onEdt.set(SwingUtilities.isEventDispatchThread());
			var observation = confirmed.get() ? EngineStop.Observation.CONFIRMED : EngineStop.Observation.WAITING;
			observedTarget.complete(selection);
			return observation;
		});
		inventory.execute();
		try {
			assertTrue(inventoryStarted.await(3, TimeUnit.SECONDS));
			SwingUtilities.invokeAndWait(() -> action.submitted(SELECTED, EngineStop.Result.REQUESTED));
			assertSame(SELECTED, observedTarget.get(3, TimeUnit.SECONDS));
			confirmed.set(true);
			assertEquals(EngineStopAction.Outcome.CONFIRMED, result.get(3, TimeUnit.SECONDS));
			assertFalse(onEdt.get());
			assertTrue(feedbackOnEdt.get());
			assertFalse(inventory.isDone());
		}
		finally {
			releaseInventory.countDown();
			SwingUtilities.invokeAndWait(action::close);
			inventory.get(3, TimeUnit.SECONDS);
		}
	}

	@Test
	void requestFailureAndStaleSelectionPermitAnotherConfirmedRequest() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var outcomes = new ArrayList<EngineStopAction.Outcome>();
			var action = new EngineStopAction(10000, outcomes::add);
			try {
				action.failed();
				action.submitted(SELECTED, EngineStop.Result.STALE);
				assertNull(action.pending());
				assertTrue(action.blocksRequest());
				action.refreshed();
				assertFalse(action.blocksRequest());
				action.submitted(REPLACEMENT, EngineStop.Result.REQUESTED);
				assertSame(REPLACEMENT, action.pending());
				action.observed(REPLACEMENT, EngineStop.Observation.CONFIRMED);
				assertEquals(List.of(EngineStopAction.Outcome.FAILED, EngineStopAction.Outcome.STALE,
					EngineStopAction.Outcome.CONFIRMED), outcomes);
			}
			finally {
				action.close();
			}
		});
	}

	@Test
	void onlyThePendingGenerationCanConfirmShutdown() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var outcomes = new ArrayList<EngineStopAction.Outcome>();
			var action = new EngineStopAction(10000, outcomes::add);
			try {
				action.requested(SELECTED);
				action.observed(SELECTED, EngineStop.Observation.UNKNOWN);
				action.observed(REPLACEMENT, EngineStop.Observation.CONFIRMED);
				assertTrue(outcomes.isEmpty());
				action.observed(SELECTED, EngineStop.Observation.CONFIRMED);
				assertEquals(List.of(EngineStopAction.Outcome.CONFIRMED), outcomes);
			}
			finally {
				action.close();
			}
		});
	}

	private static EngineStopAction.Selection selection(String cache, String token) {
		return new EngineStopAction.Selection(new EngineCache(Path.of(cache)),
			new EngineStop.Target("config", token));
	}
}
