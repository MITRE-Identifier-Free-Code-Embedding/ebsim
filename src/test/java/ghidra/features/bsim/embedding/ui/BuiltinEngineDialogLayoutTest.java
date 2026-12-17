package ghidra.features.bsim.embedding.ui;

import static ghidra.features.bsim.embedding.ui.BuiltinEngineDialog.Content.IDLE_TIMEOUT_HELP;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Frame;
import java.awt.GraphicsEnvironment;
import java.awt.event.MouseEvent;
import java.nio.file.Path;
import java.util.List;

import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.text.View;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ghidra.features.bsim.embedding.engine.EngineDefaults;
import ghidra.features.bsim.embedding.engine.EngineSettings;
import ghidra.features.bsim.embedding.engine.EngineStatus;
import ghidra.features.bsim.embedding.engine.EngineStop;

class BuiltinEngineDialogLayoutTest {
	@Test
	void stopFeedbackRemainsVisibleWhenAnotherJobClearsItsMessage(@TempDir Path cache)
			throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null, cache,
				null, false, EngineDefaults.IDLE_MINUTES, EngineDefaults.CONTEXT_TOKENS);
			var panel = new BuiltinEngineDialog.Content(settings, cache);
			panel.setOperationFeedback("Working...");
			panel.setStopFeedback("Engine shutdown could not be confirmed.");
			panel.setOperationFeedback(" ");
			panel.setOperationFeedback("Settings saved.");
			assertTrue(hasVisibleLabel(panel, "Engine shutdown could not be confirmed."));
			assertTrue(hasVisibleLabel(panel, "Settings saved."));
		});
	}

	@Test
	void unavailableStopExplainsWhatTheSelectedEngineNeeds(@TempDir Path cache) throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null, cache,
				null, false, EngineDefaults.IDLE_MINUTES, EngineDefaults.CONTEXT_TOKENS);
			var panel = new BuiltinEngineDialog.Content(settings, cache);
			var stop = findStopButton(panel);
			assertNotNull(stop);
			var row = new EngineStatus(EngineStatus.State.RUNNING, "CPU", "model.gguf", 0, "key", null);
			var guidance = java.util.Map.of(
				EngineStatus.StopUnavailable.OLDER_LAUNCHER, "exits and a new engine starts",
				EngineStatus.StopUnavailable.UNSUPPORTED_FILESYSTEM, "secure directory operations",
				EngineStatus.StopUnavailable.UNVERIFIED_RUN_PATH, "physical cache folder");
			guidance.forEach((reason, text) -> {
				panel.showEngines(List.of(new EngineStatus.Display(row, "", null, reason)), cache, 0);
				assertFalse(stop.isEnabled());
				assertTrue(stop.getToolTipText().contains(text));
			});
		});
	}

	private static boolean hasVisibleLabel(Container parent, String text) {
		for (Component child : parent.getComponents()) {
			if (child instanceof JLabel label && label.isVisible() && text.equals(label.getText())) {
				return true;
			}
			if (child instanceof Container nested && child.isVisible() && hasVisibleLabel(nested, text)) {
				return true;
			}
		}
		return false;
	}

	@Test
	void stopRequiresASelectedCapableRowAndAnIdleDialog(@TempDir Path cache) throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null, cache,
				null, false, EngineDefaults.IDLE_MINUTES, EngineDefaults.CONTEXT_TOKENS);
			var panel = new BuiltinEngineDialog.Content(settings, cache);
			var stop = findStopButton(panel);
			assertNotNull(stop);
			assertFalse(stop.isEnabled());
			var target = new EngineStop.Target("b123-cpu-Q8_0-c32768-f1",
				"aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa");
			for (var state : EngineStatus.State.values()) {
				var status = new EngineStatus(state, "CPU", "model.gguf", 0, target.configKey(), null);
				boolean capable = state == EngineStatus.State.RUNNING || state == EngineStatus.State.UNHEALTHY;
				panel.showEngines(List.of(new EngineStatus.Display(status, "")), cache, 0);
				assertFalse(stop.isEnabled(), state::name);
				if (capable) {
					panel.showEngines(List.of(new EngineStatus.Display(status, "", target)), cache, 0);
					assertTrue(stop.isEnabled(), state::name);
					panel.setBusy(true);
					assertFalse(stop.isEnabled());
					panel.setBusy(false);
					panel.setStopPending(true);
					assertFalse(stop.isEnabled());
					panel.setStopPending(false);
					assertTrue(stop.isEnabled());
				}
			}
		});
	}

	private static JButton findStopButton(Container container) {
		for (Component child : container.getComponents()) {
			if (child instanceof JButton button && "Stop...".equals(button.getText())) {
				return button;
			}
			if (child instanceof Container nested) {
				JButton found = findStopButton(nested);
				if (found != null) {
					return found;
				}
			}
		}
		return null;
	}

	@Test
	void stopWarningNamesTheKnownFoldersAndExplainsTheImpact(@TempDir Path cache) {
		var target = new EngineStop.Target("b123-cpu-Q8_0-c32768-f1",
			"aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa");
		Path first = cache.resolve("first/database");
		Path second = cache.resolve("second/database");
		String warning = BuiltinEngineDialog.stopWarning(target,
			new EngineStopDatabases.Matches(List.of(first, second), true));
		assertTrue(warning.contains(target.configKey()));
		assertTrue(warning.contains(first.toString()));
		assertTrue(warning.contains(second.toString()));
		assertTrue(warning.contains("interrupt embedding work"));
		assertTrue(warning.contains("may start it again"));
		assertTrue(warning.contains("could not be read"));
		assertTrue(warning.contains("headless sessions"));
		assertFalse(warning.contains(target.launcherToken()));
		assertTrue(BuiltinEngineDialog.stopWarning(target,
			new EngineStopDatabases.Matches(List.of(), false)).contains("No known matching databases"));
	}

	@Test
	void statusCellsShowFullTooltipsAndCommonValuesFitAtTheMinimumWidth(@TempDir Path cache)
			throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null, cache,
				null, false, EngineDefaults.IDLE_MINUTES, EngineDefaults.CONTEXT_TOKENS);
			var panel = new BuiltinEngineDialog.Content(settings, cache);
			String model = "BUSTA-IFCE-Qwen3-0.6B-Q8_0.gguf";
			String config = "b12651-macos-arm64-metal-Q8_0-c32768-f1";
			String warning = "Automatic idle stop is unavailable.";
			var engine = new EngineStatus(EngineStatus.State.RUNNING, "unknown", model,
				1024000, config, null);
			panel.showEngines(List.of(new EngineStatus.Display(engine, warning)), cache, 1024000);

			var statusPanel = (JPanel) ((BorderLayout) panel.getLayout())
				.getLayoutComponent(BorderLayout.CENTER);
			var scrollPane = (JScrollPane) ((BorderLayout) statusPanel.getLayout())
				.getLayoutComponent(BorderLayout.CENTER);
			var table = (JTable) scrollPane.getViewport().getView();
			panel.setSize(BuiltinEngineDialog.minimumContentSize());
			panel.doLayout();
			statusPanel.doLayout();
			scrollPane.doLayout();
			scrollPane.getViewport().doLayout();
			table.doLayout();

			var expected = List.of("Running", "unknown", model, "1000.0 KiB", config, warning);
			for (int column = 0; column < expected.size(); column++) {
				var cell = table.getCellRect(0, column, true);
				var hover = new MouseEvent(table, MouseEvent.MOUSE_MOVED, 0, 0,
					cell.x + cell.width / 2, cell.y + cell.height / 2, 0, false);
				assertEquals(expected.get(column), table.getToolTipText(hover),
					table.getColumnName(column));
			}
			var memory = table.getColumnModel().getColumn(3);
			var header = table.getTableHeader().getDefaultRenderer().getTableCellRendererComponent(
				table, memory.getHeaderValue(), false, false, -1, 3);
			assertTrue(memory.getWidth() >= header.getPreferredSize().width, "Memory header");
			for (int column : new int[] { 2, 3, 4 }) {
				var renderer = table.prepareRenderer(table.getCellRenderer(0, column), 0, column);
				int textWidth = renderer.getPreferredSize().width + table.getIntercellSpacing().width;
				var tableColumn = table.getColumnModel().getColumn(column);
				assertTrue(tableColumn.getPreferredWidth() >= textWidth, table.getColumnName(column));
				assertTrue(tableColumn.getWidth() >= textWidth,
					() -> table.getColumnName(column) + " needs " + textWidth +
						" pixels, got " + tableColumn.getWidth());
			}
		});
	}

	@Test
	void baseUrlTooltipShowsTheFullValueAfterEditing(@TempDir Path cache) throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null, cache,
				null, false, EngineDefaults.IDLE_MINUTES, EngineDefaults.CONTEXT_TOKENS);
			var panel = new BuiltinEngineDialog.Content(settings, cache);
			JTextField field = findField(panel, settings.baseUrl());
			assertNotNull(field);
			panel.setSize(BuiltinEngineDialog.minimumContentSize());
			layoutContents(panel);
			var insets = field.getInsets();
			int textWidth = field.getFontMetrics(field.getFont()).stringWidth(settings.baseUrl());
			assertTrue(field.getWidth() >= textWidth + insets.left + insets.right);
			var hover = new MouseEvent(field, MouseEvent.MOUSE_MOVED, 0, 0, 1, 1, 0, false);
			assertEquals(settings.baseUrl(), field.getToolTipText(hover));
			String mirror = "https://mirror.example/" + "long-directory/".repeat(20);
			field.setText(mirror);
			assertEquals(mirror, field.getToolTipText(hover));
		});
	}

	private static void layoutContents(Container container) {
		container.doLayout();
		for (Component child : container.getComponents()) {
			if (child instanceof Container nested) {
				layoutContents(nested);
			}
		}
	}

	private static JTextField findField(Container container, String text) {
		for (Component child : container.getComponents()) {
			if (child instanceof JTextField field && text.equals(field.getText())) {
				return field;
			}
			if (child instanceof Container nested) {
				var field = findField(nested, text);
				if (field != null) {
					return field;
				}
			}
		}
		return null;
	}

	@Test
	void engineDialogFitsAtMinimumAndPreferredWidths() throws Exception {
		assumeFalse(GraphicsEnvironment.isHeadless(), "Native layout requires a display");
		SwingUtilities.invokeAndWait(() -> {
			Path longPath = Path.of(System.getProperty("user.home"), "long-cache-folder".repeat(12));
			var settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, longPath, longPath,
				null, false, EngineDefaults.IDLE_MINUTES, EngineDefaults.CONTEXT_TOKENS);
			for (Dimension size : List.of(BuiltinEngineDialog.minimumContentSize(),
					BuiltinEngineDialog.preferredContentSize())) {
				var panel = new BuiltinEngineDialog.Content(settings, settings.cacheFolderOverride());
				var engine = new EngineStatus(EngineStatus.State.RUNNING,
					"MTL0: Apple Silicon", "model-Q8_0.gguf", 1024000, "config", longPath);
				panel.showEngines(List.of(new EngineStatus.Display(engine, "")),
					longPath, 1024000);
				panel.setStopFeedback("Engine shutdown could not be confirmed.");
				var window = new JDialog((Frame) null);
				try {
					panel.setPreferredSize(size);
					window.setContentPane(panel);
					window.pack();
					window.setVisible(true);
					window.validate();
					assertControlsFit(panel);
					assertEquals(settings, panel.settings());
				}
				finally {
					window.dispose();
				}
			}
		});
	}

	@ParameterizedTest
	@ValueSource(ints = { 18, 24 })
	void idleTimeoutHelpFitsAtBothWidths(int fontSize, @TempDir Path cache) throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null, cache,
				null, false, EngineDefaults.IDLE_MINUTES, EngineDefaults.CONTEXT_TOKENS);
			var panel = new BuiltinEngineDialog.Content(settings, cache);
			var note = findIdleHelp(panel);
			assertNotNull(note, "The idle timeout note is present");
			note.setFont(note.getFont().deriveFont((float) fontSize));
			note.putClientProperty("caretWidth", 1);
			var spinner = assertInstanceOf(JSpinner.class, note.getParent().getComponent(0));
			var editor = ((JSpinner.DefaultEditor) spinner.getEditor()).getTextField();
			assertEquals("Idle minutes", editor.getAccessibleContext().getAccessibleName());
			assertEquals(IDLE_TIMEOUT_HELP, editor.getAccessibleContext().getAccessibleDescription());
			var host = new JPanel(new BorderLayout());
			host.add(panel);
			host.addNotify();
			try {
				for (int width : new int[] { 1040, 900, 1040 }) {
					host.setSize(width, 540);
					host.validate();
					assertTrue(note.getX() >= spinner.getX() + spinner.getWidth(), "The note is beside the spinner");
					var insets = note.getInsets();
					var view = note.getUI().getRootView(note);
					int textWidth = note.getWidth() - insets.left - insets.right - 1;
					assertTrue(textWidth > 0);
					view.setSize(textWidth, Integer.MAX_VALUE);
					int textHeight = (int) Math.ceil(view.getPreferredSpan(View.Y_AXIS));
					assertEquals(textHeight + insets.top + insets.bottom, note.getHeight(),
						"The complete wrapped text fits at " + width + " px");
					assertEquals(note.getSize(), note.getVisibleRect().getSize());
				}
			}
			finally {
				host.removeNotify();
			}
		});
	}

	private static JTextArea findIdleHelp(Container parent) {
		for (Component child : parent.getComponents()) {
			if (child instanceof JTextArea area && IDLE_TIMEOUT_HELP.equals(area.getText())) {
				return area;
			}
			if (child instanceof Container nested) {
				var note = findIdleHelp(nested);
				if (note != null) {
					return note;
				}
			}
		}
		return null;
	}

	private static void assertControlsFit(Container panel) {
		for (Component child : panel.getComponents()) {
			if (child instanceof JPanel nested) {
				assertControlsFit(nested);
			}
			if (child instanceof JLabel label &&
					"Engine shutdown could not be confirmed.".equals(label.getText())) {
				assertTrue(label.isVisible());
				assertTrue(label.getWidth() >= label.getPreferredSize().width);
				assertTrue(label.getHeight() >= label.getPreferredSize().height);
			}
			if (child instanceof JButton || child instanceof JTextField) {
				assertTrue(child.getWidth() > 0 && child.getHeight() >= child.getMinimumSize().height,
					child::toString);
				assertTrue(panel.getBounds().getSize().width >= child.getX() + child.getWidth(),
					child::toString);
				assertTrue(panel.getHeight() >= child.getY() + child.getHeight(), child::toString);
			}
		}
	}
}
