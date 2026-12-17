package ghidra.features.bsim.embedding.ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Window;

import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;

import docking.DialogComponentProvider;
import docking.DockingWindowManager;
import docking.widgets.OptionDialog;

/** Modal engine confirmation whose dismissal is handled by Ghidra docking. */
final class EngineConfirmation extends DialogComponentProvider {
	private static final int CANCEL_CHOICE = 1;
	private int result = JOptionPane.CLOSED_OPTION;

	EngineConfirmation(String title, JComponent message, String accept) {
		super(title, true, false, true, false);
		var panel = new JPanel(new BorderLayout(10, 0));
		panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
		panel.add(new JLabel(OptionDialog.getIconForMessageType(OptionDialog.WARNING_MESSAGE)),
			BorderLayout.WEST);
		panel.add(message, BorderLayout.CENTER);
		addWorkPanel(panel);

		addOKButton();
		setOkButtonText(accept);
		okButton.setMnemonic(0);
		okButton.setName(accept);
		okButton.getAccessibleContext().setAccessibleName(accept);
		addCancelButton();
		setDefaultButton(cancelButton);
		setFocusComponent(cancelButton);
		setResizable(false);
		setRememberSize(false);
		setRememberLocation(false);
	}

	static int show(Component parent, JComponent message, String title, String accept) {
		var confirmation = new EngineConfirmation(title, message, accept);
		Component activeParent = IdentityText.activeModalParent(parent);
		Window owner = activeParent instanceof Window window ? window
			: SwingUtilities.getWindowAncestor(activeParent);
		if (owner != null) {
			// Keep this modal on the requesting tool even if a worker finishes after focus moves.
			DockingWindowManager.showDialog(owner, confirmation, activeParent);
		}
		else {
			DockingWindowManager.showDialog(activeParent, confirmation);
		}
		return confirmation.result();
	}

	int result() {
		return result;
	}

	@Override
	protected void okCallback() {
		result = JOptionPane.OK_OPTION;
		close();
	}

	@Override
	protected void cancelCallback() {
		result = CANCEL_CHOICE;
		close();
	}

	@Override
	protected void escapeCallback() {
		cancelCallback();
	}
}
