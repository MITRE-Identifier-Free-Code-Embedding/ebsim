package ghidra.features.bsim.embedding.ui;

import java.awt.*;

import javax.swing.*;
import javax.swing.text.View;

/** The Configure Database content and size policy, independent of a native dialog peer. */
public final class ConfigureDatabaseLayout {

	private ConfigureDatabaseLayout() {
	}

	/** Allows the extra wrapped note line at the narrower supported width. */
	public static Dimension minimumDialogSize() {
		return new Dimension(660, 480);
	}

	public static Dimension preferredDialogSize() {
		return new Dimension(760, 480);
	}

	/** Places wrapped text and connection rows at their measured height for the layout width. */
	public static BorderLayout wrappingBorderLayout() {
		return new ContentBorderLayout(0, 0);
	}

	/**
	 * Measures factory content on the EDT at its usable width, including content borders.
	 * Window decorations belong to the caller. Does not assign component bounds or read keys.
	 */
	public static int requiredContentHeight(JPanel content, int usableContentWidth) {
		if (!SwingUtilities.isEventDispatchThread()) {
			throw new IllegalStateException("Measure dialog content on the EDT");
		}
		if (usableContentWidth <= 0) {
			throw new IllegalArgumentException("Content width must be positive");
		}
		return requiredHeight(content, usableContentWidth);
	}

	static int textHeight(JTextArea text, int width) {
		Insets insets = text.getInsets();
		View view = text.getUI().getRootView(text);
		// BasicTextUI reserves the configured caret margin even on a read-only text area.
		Object caret = text.getClientProperty("caretWidth");
		if (!(caret instanceof Number)) {
			caret = UIManager.get("Caret.width");
		}
		int caretWidth = caret instanceof Number number && number.intValue() >= 0
				? number.intValue() : 1;
		view.setSize(Math.max(1, width - insets.left - insets.right - caretWidth),
			Integer.MAX_VALUE);
		int height = (int) Math.ceil(view.getPreferredSpan(View.Y_AXIS));
		int rows = text.getRows() * text.getFontMetrics(text.getFont()).getHeight();
		return Math.max(rows, height) + insets.top + insets.bottom;
	}

	private static int requiredHeight(Component component, int width) {
		if (component instanceof JTextArea text && text.getLineWrap()) {
			return textHeight(text, width);
		}
		if (component instanceof ServerConnectionPanel connection) {
			return connection.requiredHeight(width);
		}
		if (component instanceof Container container &&
				container.getLayout() instanceof BorderLayout border) {
			Insets insets = container.getInsets();
			int innerWidth = Math.max(1, width - insets.left - insets.right);
			int height = insets.top + insets.bottom;
			for (String edge : new String[] { BorderLayout.NORTH, BorderLayout.SOUTH }) {
				Component child = border.getLayoutComponent(container, edge);
				if (child != null && child.isVisible()) {
					height += requiredHeight(child, innerWidth) + border.getVgap();
				}
			}
			int middle = 0;
			for (String edge : new String[] { BorderLayout.WEST, BorderLayout.EAST }) {
				Component child = border.getLayoutComponent(container, edge);
				if (child != null && child.isVisible()) {
					int childWidth = child.getPreferredSize().width;
					middle = Math.max(middle, requiredHeight(child, childWidth));
					innerWidth -= childWidth + border.getHgap();
				}
			}
			Component center = border.getLayoutComponent(container, BorderLayout.CENTER);
			if (center != null && center.isVisible()) {
				middle = Math.max(middle, requiredHeight(center, Math.max(1, innerWidth)));
			}
			return height + middle;
		}
		if (component instanceof Container container &&
				container.getLayout() instanceof FlowLayout flow) {
			Insets insets = container.getInsets();
			int available = width - insets.left - insets.right - 2 * flow.getHgap();
			int rowWidth = 0;
			int rowHeight = 0;
			int height = insets.top + insets.bottom + 2 * flow.getVgap();
			for (Component child : container.getComponents()) {
				if (!child.isVisible()) {
					continue;
				}
				Dimension size = child.getPreferredSize();
				int gap = rowWidth == 0 ? 0 : flow.getHgap();
				if (rowWidth > 0 && rowWidth + gap + size.width > available) {
					height += rowHeight + flow.getVgap();
					rowWidth = 0;
					rowHeight = 0;
					gap = 0;
				}
				rowWidth += gap + size.width;
				rowHeight = Math.max(rowHeight, size.height);
			}
			return height + rowHeight;
		}

		return component.getPreferredSize().height;
	}

	/** Lays out the factory's vertical regions with their measured north/south heights. */
	private static final class ContentBorderLayout extends BorderLayout {
		ContentBorderLayout(int hgap, int vgap) {
			super(hgap, vgap);
		}

		@Override
		public void layoutContainer(Container parent) {
			Insets insets = parent.getInsets();
			int width = Math.max(1, parent.getWidth() - insets.left - insets.right);
			int top = insets.top;
			int bottom = parent.getHeight() - insets.bottom;
			Component north = getLayoutComponent(parent, NORTH);
			if (north != null && north.isVisible()) {
				int height = requiredHeight(north, width);
				north.setBounds(insets.left, top, width, height);
				top += height + getVgap();
			}
			Component south = getLayoutComponent(parent, SOUTH);
			if (south != null && south.isVisible()) {
				int height = requiredHeight(south, width);
				south.setBounds(insets.left, bottom - height, width, height);
				bottom -= height + getVgap();
			}
			Component center = getLayoutComponent(parent, CENTER);
			if (center != null && center.isVisible()) {
				center.setBounds(insets.left, top, width, Math.max(0, bottom - top));
			}
		}
	}

	public static JPanel content(JPanel directoryPanel, JRadioButton remote, JRadioButton builtin,
			JTextField serverField,
			JComponent serverStatus, ServerConnectionPanel connection, JTextArea note,
			JButton testButton, JButton okButton, JButton cancelButton) {
		ButtonGroup choices = new ButtonGroup();
		choices.add(remote);
		choices.add(builtin);
		JPanel choiceRow = new JPanel(new FlowLayout(FlowLayout.LEADING, 4, 0));
		choiceRow.add(remote);
		choiceRow.add(builtin);
		JLabel serverLabel = new JLabel("Embedding server address:");
		Runnable updateServerFields = () -> {
			boolean enabled = !builtin.isSelected();
			serverLabel.setEnabled(enabled);
			serverField.setEnabled(enabled);
			connection.setRemoteEnabled(enabled);
		};
		builtin.addItemListener(e -> updateServerFields.run());
		updateServerFields.run();

		JPanel form = new JPanel(new GridLayout(0, 1, 4, 4));
		form.add(new JLabel("Embedding database directory:"));
		form.add(directoryPanel);
		form.add(choiceRow);
		form.add(serverLabel);
		form.add(serverField);
		JPanel header = new JPanel(new ContentBorderLayout(0, 4));
		header.add(form, BorderLayout.NORTH);
		header.add(serverStatus, BorderLayout.CENTER);
		JPanel fields = new JPanel(new ContentBorderLayout(0, 6));
		fields.add(header, BorderLayout.NORTH);
		fields.add(connection, BorderLayout.CENTER);
		JPanel panel = new JPanel(new ContentBorderLayout(6, 10));
		panel.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
		panel.add(fields, BorderLayout.CENTER);
		panel.add(note, BorderLayout.SOUTH);

		JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
		buttons.setBorder(BorderFactory.createEmptyBorder(0, 12, 12, 12));
		buttons.add(testButton);
		buttons.add(okButton);
		buttons.add(cancelButton);
		JPanel content = new JPanel(new ContentBorderLayout(0, 0));
		content.add(panel, BorderLayout.CENTER);
		content.add(buttons, BorderLayout.SOUTH);
		return content;
	}
}
