package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.*;
import java.awt.geom.Rectangle2D;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.swing.*;

class ConfigureDatabaseLayoutTest {
	static final String CAPTURED = "http://" + "a".repeat(63) + "." +
		"b".repeat(63) + "." + "c".repeat(63) + "." + "d".repeat(61) + ":8046";
	private static LookAndFeel previousLookAndFeel;

	// controlledActionsFitThroughCompleteHierarchy uses the Metal-based controlled metrics.
	@BeforeAll
	static void useMetal() throws Exception {
		previousLookAndFeel = ServerConnectionPanelLayoutTest.useMetalLookAndFeel();
	}

	@AfterAll
	static void restoreLookAndFeel() throws Exception {
		ServerConnectionPanelLayoutTest.restoreLookAndFeel(previousLookAndFeel);
	}

	@Test
	void builtinChoiceRowFitsWithoutClipping() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			for (int fontSize : new int[] { 0, 13, 16, 20 }) {
				for (int width : new int[] { ConfigureDatabaseLayout.minimumDialogSize().width,
						ConfigureDatabaseLayout.preferredDialogSize().width }) {
					Fixture f = new Fixture(CAPTURED);
					if (fontSize > 0) {
						fontTree(f.content, new Font(Font.DIALOG, Font.PLAIN, fontSize));
					}
					measureAndLayout(f, width);
					assertTrue(f.remote.isSelected());
					assertEquals(f.remote.getY(), f.builtin.getY());
					assertTrue(f.builtin.getWidth() >= f.builtin.getPreferredSize().width);
					assertTrue(SwingUtilities.convertPoint(f.builtin, 0, 0, f.content).y <
						SwingUtilities.convertPoint(f.address, 0, 0, f.content).y);
				}
			}
		});
	}

	@Test
	void choosingBuiltinDisablesServerFieldAndKeyRows() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			Fixture f = new Fixture(CAPTURED);
			f.connection.offerModels(ServerConnectionPanelTest.selection(java.util.List.of("a", "b")));
			assertTrue(f.connection.modelCombo().isEnabled());
			f.builtin.doClick();
			assertFalse(f.address.isEnabled());
			for (Component row : f.connection.getComponents()) {
				assertFalse(row.isEnabled(), row.toString());
			}
			f.remote.doClick();
			assertTrue(f.address.isEnabled());
			assertEquals(CAPTURED, f.address.getText());
			assertTrue(f.connection.modelCombo().isEnabled());
			assertTrue(f.connection.keyField().isEnabled());
		});
	}

	@Test
	void measuredHeightContainsCapturedOriginAcrossWidthsAndFonts() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			for (int fontSize : new int[] { 0, 13, 16, 20 }) {
				for (int width : new int[] { 760, 660 }) {
					Fixture f = new Fixture(CAPTURED);
					if (fontSize > 0) {
						fontTree(f.content, new Font(Font.DIALOG, Font.PLAIN, fontSize));
					}
					f.showNote();
					f.content.setSize(width, ConfigureDatabaseLayout.requiredContentHeight(f.content, width));
					layoutTree(f.content);
					layoutTree(f.content);
					try {
						assertTree(f.content);
					}
					catch (AssertionError error) {
						throw new AssertionError("font=" + fontSize + " width=" + width +
							" note=" + f.connection.keyNote().getBounds() +
							" preferred=" + f.connection.keyNote().getPreferredSize() +
							" required=" + f.content.getHeight(), error);
					}
				}
			}
		});
	}

	@Test
	void measurementTracksLiveWidthsTextAndFontsWithoutAssigningBounds() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			for (String host : new String[] { "http://short.example:8046",
					"https://embedding-inference-server.research-department.example.org:8443", CAPTURED }) {
				Fixture f = new Fixture(host);
				f.showNote();
				int wide = measureAndLayout(f, 760);
				int narrow = measureAndLayout(f, 660);
				assertTrue(narrow >= wide);
				fontTree(f.content, new Font(Font.DIALOG, Font.PLAIN, 16));
				int larger = measureAndLayout(f, 660);
				assertTrue(larger > narrow);
				int wider = measureAndLayout(f, 900);
				assertTrue(larger >= wider);
				f.address.setText(host);
				f.connection.syncKeyRows();
				int blank = measureAndLayout(f, 660);
				assertTrue(blank < larger);
				f.address.setText("http://127.0.0.1:8045");
				f.connection.syncKeyRows();
				assertEquals(larger, measureAndLayout(f, 660));
				assertTrue(f.connection.keyNote().getText().contains(":8046") || host.contains(":8443"));
			}
		});
	}

	@Test
	void controlledActionsFitThroughCompleteHierarchy() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			Fixture f = new Fixture(CAPTURED);
			f.showNote();
			ServerConnectionPanelLayoutTest.controlledMetrics(f.connection);
			for (int width : new int[] { 650, 742, 1000, 650 }) {
				measureAndLayout(f, width);
				ServerConnectionPanelLayoutTest.assertUsable(f.connection);
			}
		});
	}

	@Test
	void measurementUsesCurrentTextInsetsAndCaretMargin() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			Fixture f = new Fixture(CAPTURED);
			f.showNote();
			int before = measureAndLayout(f, 660);
			f.connection.keyNote().setBorder(BorderFactory.createEmptyBorder(7, 11, 13, 17));
			f.connection.keyNote().putClientProperty("caretWidth", 4);
			f.summary.setBorder(BorderFactory.createEmptyBorder(2, 3, 5, 7));
			assertTrue(measureAndLayout(f, 660) > before);
		});
	}

	@Test
	void wrapsFailedIdentityCheckWithoutExpandingEachFormRow() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			Fixture f = new Fixture(CAPTURED);
			int initial = measureAndLayout(f, 660);
			int addressHeight = f.address.getHeight();
			f.serverStatus.setText("Server OK: model long-model-name, dimension 1024\n" +
				"Identity: not checked (The server did not return a usable response for the " +
				"identity probes. Check its method, URL and model settings and try again.)");
			int withIdentity = measureAndLayout(f, 660);
			assertTrue(withIdentity > initial);
			assertEquals(ConfigureDatabaseLayout.textHeight(f.serverStatus,
				f.serverStatus.getWidth()), f.serverStatus.getHeight());
			assertEquals(addressHeight, f.address.getHeight());
		});
	}

	private static int measureAndLayout(Fixture f, int width) {
		Rectangle rootBounds = f.content.getBounds();
		Rectangle noteBounds = f.connection.keyNote().getBounds();
		int height = ConfigureDatabaseLayout.requiredContentHeight(f.content, width);
		assertEquals(rootBounds, f.content.getBounds());
		assertEquals(noteBounds, f.connection.keyNote().getBounds());
		assertEquals(height, ConfigureDatabaseLayout.requiredContentHeight(f.content, width));
		f.content.setSize(width, height);
		layoutTree(f.content);
		assertTree(f.content);
		return height;
	}

	static class Fixture {
		final JTextField address;
		final JRadioButton remote = new JRadioButton("Server URL", true);
		final JRadioButton builtin = new JRadioButton("Run the model with Ghidra");
		final ServerConnectionPanel connection;
		final JTextArea serverStatus = new JTextArea(" ");
		final JTextArea summary = new JTextArea("Database selection is remembered for this Ghidra " +
			"user/tool. Project default: not set. Use Database Status to verify the active " +
			"database and stored data sources.");
		final JPanel content;

		Fixture(String origin) {
			address = new JTextField(origin, 34);
			connection = new ServerConnectionPanel(new ApiKeyStore(new MemoryPreferences()),
				address::getText);
			JComboBox<String> directories = new JComboBox<>();
			directories.setEditable(true);
			directories.setPrototypeDisplayValue("/path/to/embedding-bsim/database/directory/with-room");
			JPanel directory = new JPanel(new BorderLayout(6, 0));
			directory.add(directories, BorderLayout.CENTER);
			directory.add(new JButton("Browse..."), BorderLayout.EAST);
			summary.setEditable(false);
			summary.setLineWrap(true);
			summary.setWrapStyleWord(true);
			summary.setRows(3);
			serverStatus.setLineWrap(true);
			serverStatus.setWrapStyleWord(true);
			content = ConfigureDatabaseLayout.content(directory, remote, builtin, address, serverStatus,
				connection, summary, new JButton("Test server"), new JButton("OK"),
				new JButton("Cancel"));
			content.setBorder(BorderFactory.createEmptyBorder(3, 5, 7, 9));
		}

		void showNote() {
			connection.keyField().setText("layout-test-secret");
			address.setText("http://127.0.0.1:8045");
			connection.syncKeyRows();
		}
	}

	static void fontTree(Component component, Font font) {
		component.setFont(font);
		if (component instanceof Container container) {
			for (Component child : container.getComponents()) {
				fontTree(child, font);
			}
		}
	}

	static void layoutTree(Container container) {
		container.doLayout();
		for (Component child : container.getComponents()) {
			if (child instanceof Container nested) {
				layoutTree(nested);
			}
		}
	}

	static void assertTree(Container container) {
		for (Component child : container.getComponents()) {
			if (!child.isVisible()) {
				continue;
			}
			assertTrue(child.getWidth() > 0 && child.getHeight() > 0,
				() -> "Empty " + child.getClass() + child.getBounds());
			assertTrue(new Rectangle(0, 0, container.getWidth(), container.getHeight())
				.contains(child.getBounds()), () -> "Clipped " + child.getClass() +
				child.getBounds() + " in " + container.getSize());
			if (child instanceof JTextArea text) {
				try {
					for (int i = 0; i < text.getDocument().getLength(); i++) {
						Rectangle2D glyph = text.modelToView2D(i);
						assertNotNull(glyph);
						assertTrue(new Rectangle(0, 0, text.getWidth(), text.getHeight()).contains(glyph),
							"Clipped text " + i + ": " + glyph);
					}
				}
				catch (javax.swing.text.BadLocationException e) {
					throw new AssertionError(e);
				}
			}
			// Combo editor internals have look-and-feel-specific hidden/zero-size children.
			if (child instanceof JPanel nested) {
				assertTree(nested);
			}
		}
		Component[] children = container.getComponents();
		for (int i = 0; i < children.length; i++) {
			for (int j = i + 1; j < children.length; j++) {
				assertFalse(children[i].getBounds().intersects(children[j].getBounds()),
					"Overlapping siblings");
			}
		}
	}
}
