package ghidra.features.bsim.embedding.ui;

import java.awt.Component;
import java.awt.Dialog;
import java.awt.KeyboardFocusManager;
import java.awt.Window;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.Supplier;

import javax.swing.JDialog;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;

import ghidra.features.bsim.embedding.identity.DatabaseIdentity;
import ghidra.features.bsim.embedding.identity.IdentityConsent;
import ghidra.features.bsim.embedding.identity.IdentityDecision;
import ghidra.features.bsim.embedding.identity.IdentityReport;
import ghidra.features.bsim.embedding.store.DatabaseWriteLock;
import ghidra.util.task.CancelledListener;
import ghidra.util.task.TaskMonitor;

public final class IdentityText {

	static final String PUBLISHED_MODEL = "BUSTA-IFCE-Qwen3-0.6B";
	private static final DateTimeFormatter VERIFIED_DATE =
		DateTimeFormatter.ofPattern("MMM d", Locale.ENGLISH);

	private IdentityText() {
	}

	public static String statusLine(IdentityReport report) {
		if (report.lockFile().filter(DatabaseWriteLock::needsRecovery).isPresent()) {
			return "The stored vectors and recorded model require verification after an incomplete database write.";
		}
		DatabaseIdentity database = report.database();
		String text = switch (database.kind()) {
			case PUBLISHED -> database.modelId() + ", verified " +
				VERIFIED_DATE.format(database.verifiedOn());
			case CUSTOM -> "Custom model, verified " + VERIFIED_DATE.format(database.verifiedOn()) +
				" (results are not from the published " + PUBLISHED_MODEL + ")";
			case LEGACY_UNSCANNED -> "Model not yet verified (database from EBSim 1.3 or earlier; " +
				"stored functions not checked yet)";
			case LEGACY_CLEAN -> "Model not yet verified (database from EBSim 1.3 or earlier). " +
				"It is recorded at the next search or add with a matching server.";
			case LEGACY_DIFFERING -> "Model not yet verified. " + database.scan().differing() +
				" of " + database.scan().rows() + " stored functions need re-embedding " +
				"(their text starts or ends with space characters EBSim now removes); " +
				"adding functions is refused until then.";
			case NEW_EMPTY -> "Not recorded yet (recorded with the first functions added)";
			case INVALID -> "Unreadable identity record: " + database.problem();
		};
		if (report.lockFile().isPresent()) {
			return text + (text.endsWith(".") ? "" : ".") + " A database write is in progress.";
		}
		return text;
	}

	public static String reembedOffer(int differing, int rows) {
		return differing + " of the " + rows + " stored functions in this database were embedded " +
			"from text that starts or ends with space characters EBSim now removes. " +
			"Adding functions is refused until they are re-embedded. Re-embed these " +
			differing + " functions now with the configured server? Every other function is left as is.";
	}

	public static String subtitlePrefix(IdentityDecision decision) {
		return decision.severity() == IdentityDecision.Severity.OK ? "" : decision.message();
	}

	public static IdentityConsent askOnSwing(Component parent, TaskMonitor monitor) {
		return question -> confirmOnSwing(parent, "Embedding BSim Model Identity", question, monitor);
	}

	public static boolean confirmOnSwing(Component parent, String title, String question,
			TaskMonitor monitor) {
		return onSwing(monitor, () -> {
			JOptionPane pane = questionPane(question, JOptionPane.OK_CANCEL_OPTION, null, null);
			return answer(parent, title, pane, monitor,
				show -> !monitor.isCancelled() && Integer.valueOf(JOptionPane.OK_OPTION).equals(show.get()));
		}, false);
	}

	public enum OfferAnswer {
		NOT_SHOWN, DECLINED, ACCEPTED
	}

	@FunctionalInterface
	public interface OfferClaim {
		boolean claim() throws IOException;
	}

	public static OfferAnswer offerReembedOnSwing(Component parent, int differing, int rows,
			TaskMonitor monitor, OfferClaim claim) throws IOException {
		try {
			return onSwing(monitor, () -> {
				Object[] options = { "Re-embed now", "Not now" };
				JOptionPane pane = questionPane(reembedOffer(differing, rows), JOptionPane.DEFAULT_OPTION,
					options, options[1]);
				return answer(parent, "Re-embed Stored Functions", pane, monitor,
					show -> displayOffer(monitor, claim, () -> options[0].equals(show.get())));
			}, OfferAnswer.NOT_SHOWN);
		}
		catch (UncheckedIOException e) {
			throw e.getCause();
		}
	}

	/** Claims only a prompt ready to open, so cancellation in the Swing queue consumes nothing. */
	static OfferAnswer displayOffer(TaskMonitor monitor, OfferClaim claim, BooleanSupplier show) {
		try {
			if (monitor.isCancelled() || !claim.claim()) {
				return OfferAnswer.NOT_SHOWN;
			}
		}
		catch (IOException e) {
			throw new UncheckedIOException(e);
		}
		return show.getAsBoolean() ? OfferAnswer.ACCEPTED : OfferAnswer.DECLINED;
	}

	private static JOptionPane questionPane(String question, int optionType, Object[] options,
			Object initialValue) {
		return new JOptionPane(question, JOptionPane.QUESTION_MESSAGE, optionType, null, options,
			initialValue) {
			@Override
			public int getMaxCharactersPerLineCount() {
				return 75;
			}
		};
	}

	private static <T> T answer(Component parent, String title, JOptionPane pane,
			TaskMonitor monitor, Function<Supplier<Object>, T> prompt) {
		JDialog dialog = pane.createDialog(activeModalParent(parent), title);
		CancelledListener close = () -> SwingUtilities.invokeLater(dialog::dispose);
		monitor.addCancelledListener(close);
		try {
			return prompt.apply(() -> {
				// After the offer is claimed, show it in this turn. Cancellation closes it.
				dialog.setVisible(true);
				return pane.getValue();
			});
		}
		finally {
			monitor.removeCancelledListener(close);
			dialog.dispose();
		}
	}

	static Component activeModalParent(Component parent) {
		Window owner = parent instanceof Window window ? window :
			SwingUtilities.getWindowAncestor(parent);
		Window active = KeyboardFocusManager.getCurrentKeyboardFocusManager().getActiveWindow();
		// A modal configuration task may already own the tool window.
		if (active instanceof Dialog modal && modal.isModal() && modal.getOwner() == owner) {
			return active;
		}
		return parent;
	}

	static <T> T onSwing(TaskMonitor monitor, Supplier<T> prompt, T skipped) {
		if (SwingUtilities.isEventDispatchThread()) {
			return monitor.isCancelled() ? skipped : prompt.get();
		}
		FutureTask<T> pending = new FutureTask<>(() -> monitor.isCancelled() ? skipped : prompt.get());
		CancelledListener cancelPending = () -> pending.cancel(false);
		monitor.addCancelledListener(cancelPending);
		try {
			if (monitor.isCancelled()) {
				return skipped;
			}
			SwingUtilities.invokeLater(pending);
			return pending.get();
		}
		catch (CancellationException e) {
			return skipped;
		}
		catch (InterruptedException e) {
			pending.cancel(false);
			monitor.cancel();
			Thread.currentThread().interrupt();
			return skipped;
		}
		catch (ExecutionException e) {
			if (e.getCause() instanceof RuntimeException failure) {
				throw failure;
			}
			if (e.getCause() instanceof Error error) {
				throw error;
			}
			throw new IllegalStateException("Unable to show the embedding identity dialog", e.getCause());
		}
		finally {
			monitor.removeCancelledListener(cancelPending);
		}
	}
}
