package ghidra.features.bsim.embedding.ui;

import static java.awt.event.InputEvent.*;
import static java.awt.event.KeyEvent.*;
import static org.junit.jupiter.api.Assertions.*;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.KeyboardFocusManager;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.DataFlavor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;

import javax.swing.*;
import javax.swing.text.DefaultEditorKit;

import org.junit.jupiter.api.Test;

import docking.ComponentProvider;
import docking.DialogComponentProvider;
import docking.action.DockingActionIf;
import docking.action.KeyBindingData;
import ghidra.features.bsim.embedding.EmbeddingBSimSearchPlugin;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.BsimLikeResponse;
import ghidra.features.bsim.embedding.core.BsimLikeSimilarityNote;
import ghidra.features.bsim.embedding.core.BsimLikeSimilarityResult;
import ghidra.framework.plugintool.PluginEvent;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginEventListener;
import ghidra.framework.plugintool.util.ServiceListener;

class ComparisonPaneKeysTest {

	private static final String BODY = """
		int process(int value) {
		  if (value > 10) {
		    first = value ^ 0x11;
		    sink(first);
		  }
		  if (value > 20) {
		    second = value + 0x22;
		    sink(second);
		  }
		  if (value > 30) {
		    third = value - 0x33;
		    sink(third);
		  }
		  return value;
		}
		""";

	@Test
	void resultsBannerOffersTheFullIdentityAndContextWarningOnHover() throws Throwable {
		onEdt(() -> {
			String identity = "Model <verified-model>, verified 2026-11-30.";
			String warning = "The server reports a context of 2048 tokens, below the cap of 32767.";
			var provider = resultsProvider(new HeadlessTool(), identity + " " + warning);
			JPanel header = (JPanel) ((BorderLayout) provider.getComponent().getLayout())
					.getLayoutComponent(BorderLayout.NORTH);
			JLabel banner = assertInstanceOf(JLabel.class,
				((BorderLayout) header.getLayout()).getLayoutComponent(BorderLayout.NORTH));
			assertEquals(identity + " " + warning, banner.getText());
			assertTrue(banner.getMinimumSize().width < banner.getPreferredSize().width,
				"The full subtitle must not set the minimum panel width");
			assertTrue(banner.getToolTipText().contains(
				"Model &lt;verified-model&gt;, verified 2026-11-30. " + warning));
		});
	}

	@Test
	void bothPanesForwardTheDefaultPressesToTheirOwnTable() throws Throwable {
		onEdt(() -> {
			Comparison comparison = new Comparison();
			Comparison other = new Comparison();
			for (JTextPane pane : comparison.panes) {
				assertForwardedPress(comparison, pane, VK_F3, 0);
				assertForwardedPress(comparison, pane, VK_F3, SHIFT_DOWN_MASK);
				assertFalse(dispatch(pane, KEY_PRESSED, VK_F10, 0).isConsumed());
				assertTrue(comparison.tableKeys.isEmpty());
				assertTrue(other.tableKeys.isEmpty());
			}
		});
	}

	@Test
	void emptyNavigationStillForwardsBothEnabledDefaults() throws Throwable {
		onEdt(() -> {
			Comparison comparison = new Comparison();
			comparison.similarRegions.doClick(0);
			var context = comparison.provider.getActionContext(null);
			DockingActionIf next = localAction(comparison.provider, "Next Similar Region");
			DockingActionIf previous = localAction(comparison.provider, "Previous Similar Region");
			assertTrue(next.isEnabledForContext(context));
			assertTrue(previous.isEnabledForContext(context));

			for (JTextPane pane : comparison.panes) {
				assertForwardedPress(comparison, pane, VK_F3, 0);
				assertForwardedPress(comparison, pane, VK_F3, SHIFT_DOWN_MASK);
			}
			next.actionPerformed(context);
			previous.actionPerformed(context);
			assertEquals("No similar regions", comparison.position.getText());
			for (JTextPane pane : comparison.panes) {
				assertEquals(0, pane.getHighlighter().getHighlights().length);
			}
		});
	}

	@Test
	void livePlainBindingReplacesTheDefaultAndCanBeCleared() throws Throwable {
		onEdt(() -> {
			Comparison comparison = new Comparison();
			DockingActionIf next = localAction(comparison.provider, "Next Similar Region");
			bind(next, VK_F9, 0);
			for (JTextPane pane : comparison.panes) {
				assertFalse(dispatch(pane, KEY_PRESSED, VK_F3, 0).isConsumed());
				assertTrue(comparison.tableKeys.isEmpty());
				assertForwardedPress(comparison, pane, VK_F9, 0);
			}

			next.setKeyBindingData(null);
			for (JTextPane pane : comparison.panes) {
				assertFalse(dispatch(pane, KEY_PRESSED, VK_F9, 0).isConsumed());
				assertFalse(dispatch(pane, KEY_PRESSED, VK_F3, 0).isConsumed());
				assertTrue(comparison.tableKeys.isEmpty());
				assertForwardedPress(comparison, pane, VK_F3, SHIFT_DOWN_MASK);
			}
		});
	}

	@Test
	void modifiedBindingsAndEscapeAreLeftToDocking() throws Throwable {
		onEdt(() -> {
			Comparison comparison = new Comparison();
			DockingActionIf next = localAction(comparison.provider, "Next Similar Region");
			for (int modifier : List.of(ALT_DOWN_MASK, CTRL_DOWN_MASK, META_DOWN_MASK,
				ALT_GRAPH_DOWN_MASK)) {
				// Keep the exact simulated key even on platforms that normalize Ctrl to Meta.
				next.setUnvalidatedKeyBindingData(
					new KeyBindingData(KeyStroke.getKeyStroke(VK_F8, modifier)));
				for (JTextPane pane : comparison.panes) {
					assertFalse(dispatch(pane, KEY_PRESSED, VK_F8, modifier).isConsumed());
					assertEquals("Region 0 of 5", comparison.position.getText());
					assertTrue(comparison.tableKeys.isEmpty());
				}
			}
			bind(next, VK_ESCAPE, 0);
			for (JTextPane pane : comparison.panes) {
				assertFalse(dispatch(pane, KEY_PRESSED, VK_ESCAPE, 0).isConsumed());
				assertEquals("Region 0 of 5", comparison.position.getText());
				assertTrue(comparison.tableKeys.isEmpty());
			}
		});
	}

	@Test
	void selectionTakesPriorityOverADeferredNavigationBinding() throws Throwable {
		onEdt(() -> {
			Comparison comparison = new Comparison();
			for (JTextPane pane : comparison.panes) {
				// Use the real Swing selection action on a matching Shift-only navigation chord.
				pane.getInputMap().put(KeyStroke.getKeyStroke(VK_F3, SHIFT_DOWN_MASK),
					DefaultEditorKit.selectAllAction);
				pane.setCaretPosition(0);
				dispatch(pane, KEY_PRESSED, VK_F3, SHIFT_DOWN_MASK);
				assertEquals(0, pane.getSelectionStart());
				assertEquals(pane.getDocument().getLength(), pane.getSelectionEnd());
				assertEquals("Region 0 of 5", comparison.position.getText());
				assertTrue(comparison.tableKeys.isEmpty());
			}
		});
	}

	@Test
	void copyTakesPriorityWhenTheNavigationBindingMatchesCopy() throws Throwable {
		onEdt(() -> {
			Comparison comparison = new Comparison();
			DockingActionIf next = localAction(comparison.provider, "Next Similar Region");
			for (JTextPane pane : comparison.panes) {
				InputMap bindings = pane.getInputMap();
				KeyStroke copy = Arrays.stream(bindings.allKeys())
					.filter(stroke -> DefaultEditorKit.copyAction.equals(bindings.get(stroke)))
					.findFirst().orElseThrow();
				next.setUnvalidatedKeyBindingData(new KeyBindingData(copy));
				Clipboard local = new Clipboard("comparison test");
				TransferHandler textTransfer = pane.getTransferHandler();
				pane.setTransferHandler(new TransferHandler() {
					@Override
					public void exportToClipboard(JComponent source, Clipboard clipboard, int action) {
						textTransfer.exportToClipboard(source, local, action);
					}
				});

				pane.select(0, 5);
				String expected = pane.getSelectedText();
				dispatch(pane, KEY_PRESSED, copy.getKeyCode(), copy.getModifiers());
				assertTrue(local.isDataFlavorAvailable(DataFlavor.stringFlavor), "Copy must reach Swing");
				assertEquals(expected, assertDoesNotThrow(() -> local.getData(DataFlavor.stringFlavor)));
				assertEquals("Region 0 of 5", comparison.position.getText());
				assertTrue(comparison.tableKeys.isEmpty());
			}
		});
	}

	@Test
	void tabAndShiftTabNeverUseTheNavigationFallback() throws Throwable {
		onEdt(() -> {
			Comparison comparison = new Comparison();
			bind(localAction(comparison.provider, "Next Similar Region"), VK_TAB, 0);
			bind(localAction(comparison.provider, "Previous Similar Region"), VK_TAB, SHIFT_DOWN_MASK);
			for (JTextPane pane : comparison.panes) {
				dispatch(pane, KEY_PRESSED, VK_TAB, 0);
				assertEquals("Region 0 of 5", comparison.position.getText());
				assertTrue(comparison.tableKeys.isEmpty());
				dispatch(pane, KEY_PRESSED, VK_TAB, SHIFT_DOWN_MASK);
				assertEquals("Region 0 of 5", comparison.position.getText());
				assertTrue(comparison.tableKeys.isEmpty());
			}
		});
	}

	@Test
	void sharedDeferredBindingsForwardOnePressToTheTable() throws Throwable {
		onEdt(() -> {
			Comparison comparison = new Comparison();
			DockingActionIf next = localAction(comparison.provider, "Next Similar Region");
			DockingActionIf previous = localAction(comparison.provider, "Previous Similar Region");

			// Previous already owns Shift+F3 when Next is rebound to it.
			bind(next, VK_F3, SHIFT_DOWN_MASK);
			for (JTextPane pane : comparison.panes) {
				assertForwardedPress(comparison, pane, VK_F3, SHIFT_DOWN_MASK);
			}
			bind(previous, VK_F9, 0);
			bind(next, VK_F9, 0);
			for (JTextPane pane : comparison.panes) {
				assertForwardedPress(comparison, pane, VK_F9, 0);
			}
		});
	}

	@Test
	void repeatedSharedPressesQueueNoPaneOwnedChooser() throws Throwable {
		Comparison[] fixture = new Comparison[1];
		onEdt(() -> {
			Comparison comparison = new Comparison();
			fixture[0] = comparison;
			bind(localAction(comparison.provider, "Next Similar Region"), VK_F3, SHIFT_DOWN_MASK);
			JTextPane pane = comparison.panes.get(0);
			dispatch(pane, KEY_PRESSED, VK_F3, SHIFT_DOWN_MASK);
			dispatch(pane, KEY_PRESSED, VK_F3, SHIFT_DOWN_MASK);
			dispatch(pane, KEY_RELEASED, VK_F3, SHIFT_DOWN_MASK);
		});
		// Drain any dialog callbacks queued while processing the two presses.
		onEdt(() -> {
			Comparison comparison = fixture[0];
			assertEquals(0, comparison.tool.dialogCount);
			assertEquals("Region 0 of 5", comparison.position.getText());
		});
	}

	@Test
	void openMenuSuppressesDeferredNavigation() throws Throwable {
		onEdt(() -> {
			Comparison comparison = new Comparison();
			MenuSelectionManager menus = MenuSelectionManager.defaultManager();
			menus.setSelectedPath(new MenuElement[] { new JMenuItem("Menu item") });
			try {
				for (JTextPane pane : comparison.panes) {
					dispatch(pane, KEY_PRESSED, VK_F3, 0);
					assertEquals("Region 0 of 5", comparison.position.getText());
					assertTrue(comparison.tableKeys.isEmpty());
				}
			}
			finally {
				menus.clearSelectedPath();
			}
		});
	}

	private static void bind(DockingActionIf action, int code, int modifiers) {
		action.setKeyBindingData(new KeyBindingData(KeyStroke.getKeyStroke(code, modifiers)));
	}

	private static void assertForwardedPress(Comparison comparison, JTextPane pane, int code,
			int modifiers) {
		assertTrue(comparison.tableKeys.isEmpty());
		KeyEvent original = dispatch(pane, KEY_PRESSED, code, modifiers);
		assertEquals(1, comparison.tableKeys.size(), "one event must reach the results table");
		KeyEvent forwarded = comparison.tableKeys.removeFirst();
		assertNotSame(original, forwarded);
		assertSame(comparison.table, forwarded.getComponent());
		assertSame(pane, original.getComponent());
		assertEquals(KEY_PRESSED, forwarded.getID());
		assertEquals(code, forwarded.getKeyCode());
		assertEquals(modifiers, forwarded.getModifiersEx());
		assertEquals(original.getWhen(), forwarded.getWhen());
		assertEquals(original.getKeyChar(), forwarded.getKeyChar());
		assertEquals(original.getKeyLocation(), forwarded.getKeyLocation());
		assertTrue(original.isConsumed(), "consumption must return from the table");

		dispatch(pane, KEY_RELEASED, code, modifiers);
		assertTrue(comparison.tableKeys.isEmpty(), "Ghidra handles the physical release");
	}

	private static KeyEvent dispatch(JTextPane pane, int id, int code, int modifiers) {
		KeyEvent event = key(pane, id, code, modifiers);
		KeyboardFocusManager.getCurrentKeyboardFocusManager().redispatchEvent(pane, event);
		return event;
	}

	private static KeyEvent key(JTextPane pane, int id, int code, int modifiers) {
		return new KeyEvent(pane, id, System.currentTimeMillis(), modifiers, code, CHAR_UNDEFINED,
			KEY_LOCATION_STANDARD);
	}

	private static void onEdt(Runnable test) throws Throwable {
		try {
			SwingUtilities.invokeAndWait(test);
		}
		catch (InvocationTargetException e) {
			throw e.getCause();
		}
	}

	private static DockingActionIf localAction(EmbeddingBSimResultsProvider provider, String name) {
		// Read this provider's action objects without a live docking window.
		try {
			Field field = EmbeddingBSimResultsProvider.class.getDeclaredField("regionNavigationActions");
			field.setAccessible(true);
			return ((List<?>) field.get(provider)).stream()
				.map(DockingActionIf.class::cast)
				.filter(action -> action.getName().equals(name))
				.findFirst().orElseThrow();
		}
		catch (ReflectiveOperationException e) {
			throw new AssertionError("Could not read local actions on the provider", e);
		}
	}

	private static EmbeddingBSimResultsProvider resultsProvider(HeadlessTool tool, String identity) {
		var config = new EmbeddingDatabaseConfig(Path.of("."), "http://localhost", 4);
		String md5 = "0123456789abcdef0123456789abcdef";
		var query = new BsimLikeFunction(md5, "query", "x86", "gcc", "process", 0x1000, BODY);
		var match = new BsimLikeFunction(md5, "match", "x86", "gcc", "process", 0x2000, BODY);
		var note = new BsimLikeSimilarityNote(match, 0.9, 0.9);
		var result = new BsimLikeSimilarityResult(query, 1, List.of(note));
		var responses = new LinkedHashMap<String, BsimLikeResponse>();
		responses.put("All records", new BsimLikeResponse(1, 1, 1, List.of(result)));
		return new EmbeddingBSimResultsProvider(new EmbeddingBSimSearchPlugin(tool), null, config,
			responses, identity);
	}

	private static class Comparison {
		private final HeadlessTool tool = new HeadlessTool();
		private final EmbeddingBSimResultsProvider provider;
		private final JTable table;
		private final List<KeyEvent> tableKeys = new ArrayList<>();
		private final List<JTextPane> panes;
		private final JCheckBox similarRegions;
		private final JLabel position;

		Comparison() {
			provider = resultsProvider(tool, "");

			JComponent component = provider.getComponent();
			BorderLayout layout = (BorderLayout) component.getLayout();
			JPanel controls = (JPanel) layout.getLayoutComponent(BorderLayout.NORTH);
			similarRegions = Arrays.stream(controls.getComponents())
				.filter(JCheckBox.class::isInstance).map(JCheckBox.class::cast)
				.findFirst().orElseThrow();
			position = Arrays.stream(controls.getComponents())
				.filter(JLabel.class::isInstance).map(JLabel.class::cast)
				.filter(label -> label.getText().startsWith("Region ")).findFirst().orElseThrow();
			JSplitPane split = (JSplitPane) layout.getLayoutComponent(BorderLayout.CENTER);
			table = (JTable) ((JScrollPane) split.getTopComponent()).getViewport().getView();
			table.addKeyListener(new KeyAdapter() {
				@Override
				public void keyPressed(KeyEvent event) {
					tableKeys.add(event);
					event.consume();
				}

				@Override
				public void keyReleased(KeyEvent event) {
					tableKeys.add(event);
				}
			});
			JSplitPane detail = (JSplitPane) split.getBottomComponent();
			JScrollPane queryScroll = (JScrollPane) detail.getLeftComponent();
			JScrollPane matchScroll = (JScrollPane) detail.getRightComponent();
			panes = List.of((JTextPane) queryScroll.getViewport().getView(),
				(JTextPane) matchScroll.getViewport().getView());
		}
	}

	private static class HeadlessTool extends PluginTool {
		private int dialogCount;

		@Override
		public void showDialog(DialogComponentProvider provider, Component source) {
			dialogCount++;
		}

		@Override
		public void addServiceListener(ServiceListener listener) {
		}

		@Override
		public void addEventListener(Class<? extends PluginEvent> type, PluginEventListener listener) {
		}

		@Override
		public void addComponentProvider(ComponentProvider provider, boolean show) {
		}
	}
}
