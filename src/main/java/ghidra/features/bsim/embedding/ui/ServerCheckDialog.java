package ghidra.features.bsim.embedding.ui;

import ghidra.features.bsim.embedding.model.ServerCheckException;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Window;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;

/**
 * Explains why the embedding server check failed. The explanation and the verification commands
 * are shown in read-only text areas so they can be selected and copied.
 */
public final class ServerCheckDialog {

	private ServerCheckDialog() {
	}

	/** Shows the failure without blocking the caller (the dialog is non-modal). */
	public static void showFailure(Component parent, ServerCheckException e) {
		Runnable show = () -> build(parent, e).setVisible(true);
		if (SwingUtilities.isEventDispatchThread()) {
			show.run();
		}
		else {
			SwingUtilities.invokeLater(show);
		}
	}

	private static JDialog build(Component parent, ServerCheckException e) {
		Window owner = parent instanceof Window w ? w : SwingUtilities.getWindowAncestor(parent);
		JDialog dialog = new JDialog(owner, "Embedding Server Check Failed",
			java.awt.Dialog.ModalityType.MODELESS);

		JTextArea explanation = new JTextArea(e.explanation());
		explanation.setEditable(false);
		explanation.setOpaque(false);
		explanation.setColumns(60);
		explanation.setLineWrap(true);
		explanation.setWrapStyleWord(true);
		explanation.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0));

		JTextArea commands = new JTextArea(String.join("\n", e.verifyCommands()));
		commands.setEditable(false);
		commands.setFont(new Font(Font.MONOSPACED, Font.PLAIN, commands.getFont().getSize()));
		commands.setLineWrap(true);
		commands.setCaretPosition(0);
		JScrollPane commandsScroll = new JScrollPane(commands);
		commandsScroll.setPreferredSize(new Dimension(640, 140));

		JPanel center = new JPanel(new BorderLayout(0, 4));
		center.add(explanation, BorderLayout.NORTH);
		JPanel commandsPanel = new JPanel(new BorderLayout(0, 4));
		commandsPanel.add(new JLabel(ServerCheckStatus.commandsLabel(e)), BorderLayout.NORTH);
		commandsPanel.add(commandsScroll, BorderLayout.CENTER);
		center.add(commandsPanel, BorderLayout.CENTER);
		center.setBorder(BorderFactory.createEmptyBorder(12, 12, 8, 12));

		JButton close = new JButton("Close");
		close.addActionListener(ev -> dialog.dispose());
		JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
		buttons.setBorder(BorderFactory.createEmptyBorder(0, 12, 12, 12));
		buttons.add(close);

		JPanel content = new JPanel(new BorderLayout());
		content.add(center, BorderLayout.CENTER);
		content.add(buttons, BorderLayout.SOUTH);
		dialog.setContentPane(content);
		dialog.getRootPane().setDefaultButton(close);
		dialog.pack();
		dialog.setLocationRelativeTo(parent);
		return dialog;
	}
}
