package ghidra.features.bsim.embedding;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.awt.Component;
import java.awt.Container;
import java.awt.GraphicsEnvironment;
import java.awt.Point;
import java.awt.Robot;
import java.awt.event.KeyEvent;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.*;
import javax.swing.event.CellEditorListener;
import javax.swing.event.ChangeEvent;
import javax.swing.table.DefaultTableModel;

import org.junit.jupiter.api.Test;

class StoredMatchDialogTest {

	@Test
	void escapeCancelsFromTheReviewFocusOwnerWithoutApplying() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var model = new DefaultTableModel(new Object[][] { { true } }, new Object[] { "Apply" }) {
				@Override
				public Class<?> getColumnClass(int column) {
					return Boolean.class;
				}
			};
			JTable table = new JTable(model);
			JTextPane current = new JTextPane();
			JTextPane stored = new JTextPane();
			var closed = new AtomicBoolean();
			var applied = new AtomicBoolean();
			JButton apply = new JButton("Apply");
			apply.addActionListener(event -> applied.set(true));
			JButton cancel = new JButton("Cancel");
			cancel.addActionListener(event -> closed.set(true));
			JRootPane root = new JRootPane();
			JPanel content = new JPanel();
			content.add(new JScrollPane(table));
			content.add(new JScrollPane(current));
			content.add(new JScrollPane(stored));
			content.add(apply);
			content.add(cancel);
			root.setContentPane(content);
			root.setDefaultButton(cancel);
			EmbeddingBSimPlugin.registerReviewCancellation(root, table, cancel);

			assertTrue(table.editCellAt(0, 0));
			for (Component focus : new Component[] {
				table, current, stored, apply, cancel, table.getEditorComponent()
			}) {
				closed.set(false);
				sendEscapeToFocusOwner((JComponent) focus);
				assertTrue(closed.get(), focus.getClass().getSimpleName() + " must close via Cancel");
				assertFalse(applied.get());
			}
		});
	}

	@Test
	void defaultOptionsFitTheOverwriteLabelAndWrappedDatabaseNote() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var form = new EmbeddingBSimPlugin.SourceMatchNameOptionsForm(
				Path.of("/Users/analyst/" + "analysis/binary-comparison/".repeat(10) + "store"));
			form.setSize(700, 365);
			layout(form);
			assertTrue(form.overwriteExistingNames.getWidth() >=
				form.overwriteExistingNames.getPreferredSize().width, "Overwrite label is clipped");
			assertTrue(form.note.getLineWrap(), "Database note must wrap");
			assertTrue(form.note.getHeight() >= form.note.getPreferredSize().height,
				"Wrapped database note is clipped");
		});
	}

	@Test
	void optionsPlaceReadableMarginHelpAndDatabaseDirectlyBelowTheFilters() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var form = new EmbeddingBSimPlugin.SourceMatchNameOptionsForm(Path.of("/fixture/store"));
			form.setSize(700, 440);
			layout(form);
			Point overwrite = SwingUtilities.convertPoint(form.overwriteExistingNames, 0,
				form.overwriteExistingNames.getHeight(), form);
			Point database = SwingUtilities.convertPoint(form.note, 0, 0, form);
			assertAll(
				() -> assertTrue(database.y - overwrite.y < 100,
					"Database note should follow the controls"),
				() -> assertTrue(hasGuide(form), "Visible margin guidance is missing"));
		});
	}

	@Test
	void nativeEscapeCancelsAnActiveCheckboxEditorBeforeDisposing() throws Exception {
		assumeFalse(GraphicsEnvironment.isHeadless(), "Requires an isolated native display");
		var cancelled = new AtomicBoolean();
		var applied = new AtomicBoolean();
		var windows = new JDialog[1];
		var tables = new JTable[1];
		var editors = new JCheckBox[1];
		try {
			SwingUtilities.invokeAndWait(() -> {
				var fixture = new JDialog();
				windows[0] = fixture;
				JTable table = new JTable(new DefaultTableModel(
					new Object[][] { { false } }, new Object[] { "Apply" }) {
					@Override
					public Class<?> getColumnClass(int column) {
						return Boolean.class;
					}
				});
				tables[0] = table;
				JPanel content = new JPanel();
				content.add(table);
				JButton apply = new JButton("Apply");
				apply.addActionListener(event -> applied.set(true));
				content.add(apply);
				JButton cancel = new JButton("Cancel");
				cancel.addActionListener(event -> fixture.dispose());
				content.add(cancel);
				fixture.setContentPane(content);
				EmbeddingBSimPlugin.registerReviewCancellation(fixture.getRootPane(), table, cancel);
				fixture.pack();
				fixture.setVisible(true);
				assertTrue(table.editCellAt(0, 0));
				table.getCellEditor().addCellEditorListener(new CellEditorListener() {
					@Override
					public void editingStopped(ChangeEvent event) {
						fail("Escape committed the cell editor");
					}

					@Override
					public void editingCanceled(ChangeEvent event) {
						cancelled.set(true);
					}
				});
				JCheckBox editor = (JCheckBox) table.getEditorComponent();
				editors[0] = editor;
				editor.setSelected(true);
				editor.requestFocusInWindow();
			});
			var focused = new AtomicBoolean();
			for (int attempt = 0; attempt < 50 && !focused.get(); attempt++) {
				SwingUtilities.invokeAndWait(() -> {
					focused.set(editors[0].isFocusOwner());
					if (!focused.get()) {
						editors[0].requestFocusInWindow();
					}
				});
				Thread.sleep(20);
			}
			assertTrue(focused.get(), "The checkbox editor must actually receive Escape");
			Robot robot = new Robot();
			robot.keyPress(KeyEvent.VK_ESCAPE);
			robot.keyRelease(KeyEvent.VK_ESCAPE);
			robot.waitForIdle();
			SwingUtilities.invokeAndWait(() -> {
				assertFalse(windows[0].isShowing());
				assertTrue(cancelled.get(), "Escape must cancel the editor before disposing");
				assertFalse(tables[0].isEditing());
				assertEquals(false, tables[0].getValueAt(0, 0));
				assertFalse(applied.get());
			});
		}
		finally {
			SwingUtilities.invokeAndWait(() -> {
				if (windows[0] != null) {
					windows[0].dispose();
				}
			});
		}
	}

	private static boolean hasGuide(Container container) {
		for (Component child : container.getComponents()) {
			if (child instanceof JTextArea text &&
				text.getText().contains("Lowering the margin admits weaker matches") &&
				text.getText().contains("the other filters narrow the list")) {
				return true;
			}
			if (child instanceof Container nested && hasGuide(nested)) {
				return true;
			}
		}
		return false;
	}

	private static void sendEscapeToFocusOwner(JComponent focus) {
		KeyEvent event = new KeyEvent(focus, KeyEvent.KEY_PRESSED, 0, 0, KeyEvent.VK_ESCAPE,
			KeyEvent.CHAR_UNDEFINED);
		KeyStroke key = KeyStroke.getKeyStrokeForEvent(event);
		Object binding = focus.getInputMap(JComponent.WHEN_FOCUSED).get(key);
		assertNotNull(binding, focus.getClass().getSimpleName() + " has no focused Escape action");
		assertTrue(SwingUtilities.notifyAction(focus.getActionMap().get(binding), key, event, focus, 0));
	}

	private static void layout(Container container) {
		container.doLayout();
		for (Component child : container.getComponents()) {
			if (child instanceof Container nested) {
				layout(nested);
			}
		}
	}
}
