package ghidra.features.bsim.embedding.ui;

import java.io.IOException;
import java.net.URI;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * Decides whether a background server check may still act on its dialog. Cancel and the window
 * close button stay active while a check runs. Once the user backs out, or edits the server
 * address so it no longer names the server that was checked, the check's result must not apply
 * API key settings, report on the new address or open a failure dialog over a window that is
 * gone. Use it on the Swing thread only.
 */
public final class CheckOutcomeGate {

	private final BooleanSupplier showing;
	private final Supplier<String> addressField;
	private boolean cancelled;

	/**
	 * @param showing whether the dialog is still on screen, for example {@code dialog::isShowing}
	 * @param addressField the server address field's current text
	 */
	public CheckOutcomeGate(BooleanSupplier showing, Supplier<String> addressField) {
		this.showing = showing;
		this.addressField = addressField;
	}

	/**
	 * Whether a check started for {@code checkedAddress} still matches the address field. A check
	 * whose address was edited while it ran must not report on the new address.
	 */
	public static boolean isCurrent(String checkedAddress, String fieldText) {
		return fieldText != null && checkedAddress.equals(fieldText.trim());
	}

	/** Call when the user presses Cancel or closes the window. */
	public void cancel() {
		cancelled = true;
	}

	/** True while the user has not backed out and the dialog is still showing. */
	public boolean isOpen() {
		return !cancelled && showing.getAsBoolean();
	}

	/**
	 * Whether the result of a check of {@code checkedAddress} may act: the dialog is open and the
	 * address field still holds that address.
	 */
	public boolean accepts(String checkedAddress) {
		return isOpen() && isCurrent(checkedAddress, addressField.get());
	}

	/** Accepts an action that has no external-server credentials to apply. */
	public boolean applyIfAccepted(String address, Runnable onAccepted) {
		if (!accepts(address)) {
			return false;
		}
		onAccepted.run();
		return true;
	}

	/**
	 * Accepts checked database metadata only after its exact auth snapshot was conditionally
	 * applied. The callback selects the database and disposes the dialog only on acceptance.
	 */
	public boolean applyIfAccepted(String address, ServerConnectionPanel.Snapshot snapshot,
			URI server, Runnable onAccepted) {
		if (!accepts(address) || !snapshot.applyTo(server)) {
			return false;
		}
		onAccepted.run();
		return true;
	}
	/** Commits a consented database and credentials only while the dialog and snapshot agree. */
	public boolean applyIfAccepted(String address, ServerConnectionPanel.Snapshot snapshot,
			URI server, ApiKeyStore.ConfigurationWrite configuration, Runnable onAccepted)
			throws IOException {
		if (!accepts(address) || !snapshot.applyTo(server, configuration)) {
			return false;
		}
		onAccepted.run();
		return true;
	}

}
