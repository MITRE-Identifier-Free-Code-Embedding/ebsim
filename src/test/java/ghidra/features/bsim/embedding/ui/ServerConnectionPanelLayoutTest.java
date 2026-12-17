package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.*;
import java.lang.reflect.InvocationTargetException;
import java.util.List;

import javax.swing.*;

import javax.swing.plaf.metal.MetalLookAndFeel;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ServerConnectionPanelLayoutTest {
	private static LookAndFeel previousLookAndFeel;

	// The controlled metrics assume Metal text field insets. A non-headless toolkit on macOS
	// defaults to the Aqua look and feel, whose text fields have larger minimum widths.
	@BeforeAll
	static void useMetal() throws Exception {
		previousLookAndFeel = useMetalLookAndFeel();
	}

	@AfterAll
	static void restoreLookAndFeel() throws Exception {
		restoreLookAndFeel(previousLookAndFeel);
	}

	static LookAndFeel useMetalLookAndFeel() throws Exception {
		return useLookAndFeel(new MetalLookAndFeel());
	}

	static LookAndFeel useLookAndFeel(LookAndFeel target) throws Exception {
		LookAndFeel[] previous = new LookAndFeel[1];
		SwingUtilities.invokeAndWait(() -> {
			LookAndFeel saved = UIManager.getLookAndFeel();
			boolean installed = false;
			try {
				UIManager.setLookAndFeel(target);
				installed = true;
			}
			catch (UnsupportedLookAndFeelException e) {
				throw new IllegalStateException(e);
			}
			finally {
				if (!installed) {
					setLookAndFeelIfPresent(saved);
				}
			}
			previous[0] = saved;
		});
		return previous[0];
	}

	// A null saved look and feel means the pin never happened, so the current one stays.
	static void restoreLookAndFeel(LookAndFeel previous) throws Exception {
		SwingUtilities.invokeAndWait(() -> setLookAndFeelIfPresent(previous));
	}

	private static void setLookAndFeelIfPresent(LookAndFeel lookAndFeel) {
		if (lookAndFeel == null) {
			return;
		}
		try {
			UIManager.setLookAndFeel(lookAndFeel);
		}
		catch (UnsupportedLookAndFeelException e) {
			throw new IllegalStateException(e);
		}
	}

	@Test
	void failedLookAndFeelPinKeepsThePreviousLookAndFeel() throws Exception {
		LookAndFeel before = currentLookAndFeel();
		MetalLookAndFeel unsupported = new MetalLookAndFeel() {
			@Override
			public boolean isSupportedLookAndFeel() {
				return false;
			}
		};

		assertThrows(InvocationTargetException.class, () -> useLookAndFeel(unsupported));
		assertSame(before, currentLookAndFeel());

		// After a failed pin, the saved look and feel is null; restoring must keep the current one.
		restoreLookAndFeel(null);
		assertSame(before, currentLookAndFeel());
	}

	private static LookAndFeel currentLookAndFeel() throws Exception {
		LookAndFeel[] current = new LookAndFeel[1];
		SwingUtilities.invokeAndWait(() -> current[0] = UIManager.getLookAndFeel());
		return current[0];
	}

	@ParameterizedTest
	@ValueSource(ints = { 612, 704 })
	void controlledMinimumProfileKeepsBothInputsAndActionsVisible(int width) throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			ServerConnectionPanel panel = panel();
			controlledMetrics(panel);
			assertTrue(panel.keyNote().getText().isBlank());
			panel.setSize(width, 2000);
			ConfigureDatabaseLayoutTest.layoutTree(panel);
			assertUsable(panel);
			layout(panel, width);
		});
	}

	@Test
	void compactAndContinuedRowsFollowCurrentMetrics() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			ServerConnectionPanel panel = panel();
			controlledMetrics(panel);
			layout(panel, 1400);
			assertSameRow(panel.keyField(), panel.saveKeyBox());
			assertTrue(panel.envVarField().getWidth() > panel.keyField().getWidth());
			assertSameRow(panel.saveKeyBox(), forget(panel));
			int compact = panel.requiredHeight(1400);
			layout(panel, 704);
			assertBelow(panel.saveKeyBox(), panel.keyField());
			assertSameRow(panel.saveKeyBox(), forget(panel));
			assertTrue(panel.requiredHeight(704) > compact);
			assertEquals(panel.envVarField().getWidth(), panel.keyField().getWidth());
			layout(panel, 1400);
			assertSameRow(panel.keyField(), panel.saveKeyBox());
			// Metrics change after construction, at the same width.
			panel = panel();
			layout(panel, 1000);
			assertSameRow(panel.keyField(), panel.saveKeyBox());
			ConfigureDatabaseLayoutTest.fontTree(panel, new Font(Font.DIALOG, Font.PLAIN, 20));
			layout(panel, 1000);
			assertBelow(panel.saveKeyBox(), panel.keyField());
			String note = "The key typed for " + ConfigureDatabaseLayoutTest.CAPTURED +
				" is kept for that address; it returns if you change the address back.";
			panel.keyNote().setText(note);
			layout(panel, 612);
			int withNote = panel.requiredHeight(612);
			panel.keyNote().setText(" ");
			layout(panel, 612);
			assertTrue(panel.requiredHeight(612) < withNote);
			panel.keyNote().setText(note);
			layout(panel, 612);
			assertEquals(withNote, panel.requiredHeight(612));
		});
	}

	@Test
	void actionsWrapAndUseFullWidthWhenRequired() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			ServerConnectionPanel panel = panel();
			controlledMetrics(panel);
			layout(panel, 612);
			assertBelow(panel.saveKeyBox(), panel.keyField());
			assertBelow(forget(panel), panel.saveKeyBox());
			assertEquals(panel.keyField().getX(), panel.saveKeyBox().getX());
			// 500 fits the full panel but cannot fit beside the 166-pixel label.
			panel.setBorder(BorderFactory.createEmptyBorder(3, 5, 7, 9));
			panel.saveKeyBox().setPreferredSize(new Dimension(500,
				panel.saveKeyBox().getPreferredSize().height));
			layout(panel, 612);
			assertEquals(panel.getInsets().left, panel.saveKeyBox().getX());
			assertBelow(forget(panel), panel.saveKeyBox());
			assertEquals(panel.keyField().getX(), forget(panel).getX());
			forget(panel).setPreferredSize(new Dimension(500, forget(panel).getPreferredSize().height));
			layout(panel, 612);
			assertEquals(panel.getInsets().left, forget(panel).getX());
		});
	}

	@Test
	void layoutPreservesControlsDocumentsAndTraversalOrder() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			MemoryPreferences preferences = new MemoryPreferences();
			ServerConnectionPanel panel = new ServerConnectionPanel(new ApiKeyStore(preferences),
				() -> "http://127.0.0.1:8045");
			panel.modelCombo().addItem("test-model");
			panel.modelCombo().setEnabled(true);
			panel.keyField().setText("dummy-layout-key");
			panel.envVarField().setText("LAYOUT_KEY");
			panel.saveKeyBox().setSelected(true);
			Component[] controls = panel.getComponents();
			var variableDocument = panel.envVarField().getDocument();
			var passwordDocument = panel.keyField().getDocument();
			var noteDocument = panel.keyNote().getDocument();
			var savedPreferences = java.util.Map.copyOf(preferences.values());
			List<Component> order = List.of(panel.modelCombo(), panel.envVarField(),
				panel.keyField(), panel.saveKeyBox(), forget(panel));
			for (int font : new int[] { 13, 20, 13 }) {
				ConfigureDatabaseLayoutTest.fontTree(panel, new Font(Font.DIALOG, Font.PLAIN, font));
				for (int width : new int[] { 1400, 704, 612, 1400 }) {
					layout(panel, width);
					assertArrayEquals(controls, panel.getComponents());
					for (Component control : controls) {
						assertSame(panel, control.getParent());
					}
					for (int i = 0; i < order.size() - 1; i++) {
						Component before = order.get(i);
						Component after = order.get(i + 1);
						assertTrue(panel.getComponentZOrder(before) < panel.getComponentZOrder(after));
						assertTrue(after.getY() >= before.getY() + before.getHeight() ||
							after.getX() >= before.getX() + before.getWidth(),
							"Logical traversal must follow visual input/action order");
					}
				}
			}
			assertSame(variableDocument, panel.envVarField().getDocument());
			assertSame(passwordDocument, panel.keyField().getDocument());
			assertSame(noteDocument, panel.keyNote().getDocument());
			assertEquals("dummy-layout-key", new String(panel.keyField().getPassword()));
			assertEquals("LAYOUT_KEY", panel.envVarField().getText());
			assertEquals("test-model", panel.requestedModel());
			assertTrue(panel.saveKeyBox().isSelected());
			assertEquals(savedPreferences, preferences.values());
			assertEquals("Save key in my Ghidra preferences", panel.saveKeyBox().getText());
			assertEquals("Forget key", forget(panel).getText());
			assertEquals("a-model-name-of-reasonable-length", panel.modelCombo().getPrototypeDisplayValue());
		});
	}

	static void controlledMetrics(ServerConnectionPanel panel) {
		ConfigureDatabaseLayoutTest.fontTree(panel, new Font(Font.DIALOG, Font.PLAIN, 20));
		for (Component child : panel.getComponents()) {
			if (child instanceof JLabel label && label.getText().equals("API key variable:")) {
				metric(child, 166);
			}
		}
		metric(panel.saveKeyBox(), 380);
		metric(forget(panel), 134);
		assertEquals(5, panel.envVarField().getMinimumSize().width);
		assertEquals(5, panel.keyField().getMinimumSize().width);
	}

	private static void metric(Component component, int width) {
		Dimension size = new Dimension(width, component.getPreferredSize().height);
		component.setPreferredSize(size);
		component.setMinimumSize(size);
	}

	private static ServerConnectionPanel panel() {
		return new ServerConnectionPanel(new ApiKeyStore(new MemoryPreferences()),
			() -> "http://127.0.0.1:8045");
	}

	static JButton forget(ServerConnectionPanel panel) {
		for (Component child : panel.getComponents()) {
			if (child instanceof JButton button) {
				return button;
			}
		}
		throw new AssertionError("Missing Forget key action");
	}

	private static void layout(ServerConnectionPanel panel, int width) {
		Rectangle[] before = java.util.Arrays.stream(panel.getComponents())
			.map(Component::getBounds).toArray(Rectangle[]::new);
		int height = panel.requiredHeight(width);
		assertEquals(height, panel.requiredHeight(width));
		assertArrayEquals(before, java.util.Arrays.stream(panel.getComponents())
			.map(Component::getBounds).toArray(Rectangle[]::new));
		panel.setSize(width, height);
		ConfigureDatabaseLayoutTest.layoutTree(panel);
		assertUsable(panel);
	}

	static void assertUsable(ServerConnectionPanel panel) {
		assertTrue(panel.modelCombo().getWidth() >= panel.modelCombo().getMinimumSize().width,
			"Model intrinsic minimum must fit without capping its prototype");
		assertAll("Both inputs retain their actual Swing minima",
			() -> assertInput(panel.envVarField()), () -> assertInput(panel.keyField()));
		for (Component child : panel.getComponents()) {
			if (child instanceof JLabel || child instanceof AbstractButton) {
				assertTrue(child.getWidth() >= child.getPreferredSize().width &&
					child.getHeight() >= child.getPreferredSize().height,
					() -> "Caption clipped: " + child.getClass() + child.getBounds());
			}
		}
		ConfigureDatabaseLayoutTest.assertTree(panel);
	}

	private static void assertInput(JTextField input) {
		assertTrue(input.getWidth() >= input.getMinimumSize().width &&
			input.getHeight() >= input.getMinimumSize().height,
			() -> "Input below minimum: " + input.getClass() + input.getBounds());
	}

	private static void assertSameRow(Component a, Component b) {
		assertTrue(a.getY() < b.getY() + b.getHeight() && b.getY() < a.getY() + a.getHeight(),
			"Expected shared row");
	}

	private static void assertBelow(Component a, Component b) {
		assertTrue(a.getY() >= b.getY() + b.getHeight(), "Expected continued row");
	}
}
