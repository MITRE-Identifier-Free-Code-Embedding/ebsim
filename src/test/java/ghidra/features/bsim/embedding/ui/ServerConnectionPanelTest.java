package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Rectangle;
import java.awt.geom.Rectangle2D;
import java.net.URI;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import javax.swing.*;
import javax.swing.text.JTextComponent;

import ghidra.features.bsim.embedding.model.EmbeddingServerMetadata;
import ghidra.features.bsim.embedding.model.ServerCheckException;
import ghidra.features.bsim.embedding.model.ServerAuth.AuthSettings;

class ServerConnectionPanelTest {

	private static final String SERVER = "http://127.0.0.1:8011/v1/models";
	private static final URI SERVER_URI = URI.create(SERVER);

	private final MemoryPreferences node = new MemoryPreferences();
	private final ApiKeyStore store = new ApiKeyStore(node);

	private ServerConnectionPanel panel() {
		return new ServerConnectionPanel(store, () -> SERVER);
	}

	@Test
	void wizardPanelCannotForgetTheSavedKey() throws Exception {
		store.save(SERVER_URI, "TEST_KEY", "saved");
		var original = store.settingsFor(SERVER_URI);
		SwingUtilities.invokeAndWait(() -> {
			var wizard = new ServerConnectionPanel(store, () -> SERVER, false);
			assertFalse(hasVisibleForgetAction(wizard));
			assertTrue(hasVisibleForgetAction(panel()));
			wizard.forgetKey();
			assertEquals(original, store.settingsFor(SERVER_URI));
			assertTrue(store.hasSavedKey(SERVER_URI));
		});
	}

	private static boolean hasVisibleForgetAction(ServerConnectionPanel panel) {
		return Arrays.stream(panel.getComponents())
			.anyMatch(component -> component instanceof JButton button && button.isVisible() &&
				button.getText().equals("Forget key"));
	}

	static ServerCheckException selection(List<String> offered) {
		return new ServerCheckException(ServerCheckException.Stage.MODELS, "pick", List.of(),
			offered, null);
	}

	@Test
	void blankSnapshotFreezesEffectiveSettingsBeforeReplacement() {
		store.save(SERVER_URI, "TEAM_KEY", "original");
		ServerConnectionPanel panel = panel();
		ServerConnectionPanel.Snapshot snapshot = panel.snapshot();
		AuthSettings checked = snapshot.pendingSettings(SERVER_URI);
		store.save(SERVER_URI, "OTHER_KEY", "replacement");
		assertEquals(checked, snapshot.pendingSettings(SERVER_URI));
		snapshot.applyTo(SERVER_URI);
		assertEquals(new AuthSettings("OTHER_KEY", "replacement"), store.settingsFor(SERVER_URI));
	}

	@Test
	void blankSnapshotCannotResaveRemovedKey() {
		store.useForSession(SERVER_URI, "original");
		ServerConnectionPanel.Snapshot snapshot = panel().snapshot();
		store.clear(SERVER_URI);
		snapshot.applyTo(SERVER_URI);
		assertNull(store.settingsFor(SERVER_URI).savedKey());
		assertEquals(new AuthSettings("", "original"), snapshot.pendingSettings(SERVER_URI));
	}

	@Test
	void forgetDuringTypedKeyCheckCannotRestoreSavedOrSessionKey() {
		for (boolean save : new boolean[] { false, true }) {
			ServerConnectionPanel panel = panel();
			panel.keyField().setText("typed-key");
			panel.saveKeyBox().setSelected(save);
			ServerConnectionPanel.Snapshot snapshot = panel.snapshot();
			panel.forgetKey();
			snapshot.applyTo(SERVER_URI);
			assertNull(store.settingsFor(SERVER_URI).savedKey(), "Forget must win");
			assertFalse(store.hasSavedKey(SERVER_URI));
		}
	}

	@Test
	void modelPickerStartsEmptyAndDisabled() {
		ServerConnectionPanel panel = panel();
		assertEquals("", panel.requestedModel());
		assertFalse(panel.modelCombo().isEnabled());
		assertEquals(0, panel.modelCombo().getItemCount());
	}

	@Test
	void severalModelsFillThePickerAndWaitForAChoice() {
		ServerConnectionPanel panel = panel();
		assertTrue(panel.offerModels(selection(List.of("a", "b", "c"))));
		assertTrue(panel.modelCombo().isEnabled());
		assertEquals(3, panel.modelCombo().getItemCount());
		assertEquals("", panel.requestedModel());
		panel.modelCombo().setSelectedItem("b");
		assertEquals("b", panel.requestedModel());
	}

	@Test
	void requestedModelStaysSelectedWhenOfferedAgain() {
		ServerConnectionPanel panel = panel();
		panel.offerModels(selection(List.of("a", "b")));
		panel.modelCombo().setSelectedItem("b");
		panel.offerModels(selection(List.of("a", "b", "c")));
		assertEquals("b", panel.requestedModel());
	}

	@Test
	void otherFailuresDoNotTouchThePicker() {
		ServerConnectionPanel panel = panel();
		assertFalse(panel.offerModels(selection(List.of())));
		assertFalse(panel.modelCombo().isEnabled());
		assertEquals(0, panel.modelCombo().getItemCount());
	}

	@Test
	void singleModelIsShownReadOnly() {
		ServerConnectionPanel panel = panel();
		panel.showVerified(new EmbeddingServerMetadata(SERVER, "only", 3));
		assertFalse(panel.modelCombo().isEnabled());
		assertEquals(1, panel.modelCombo().getItemCount());
		assertEquals("only", panel.requestedModel());
	}

	@Test
	void verifiedChoiceKeepsThePickerOpen() {
		ServerConnectionPanel panel = panel();
		panel.offerModels(selection(List.of("a", "b")));
		panel.modelCombo().setSelectedItem("b");
		panel.showVerified(new EmbeddingServerMetadata(SERVER, "b", 3));
		assertTrue(panel.modelCombo().isEnabled());
		assertEquals(2, panel.modelCombo().getItemCount());
		assertEquals("b", panel.requestedModel());
	}

	@Test
	void resetClearsThePicker() {
		ServerConnectionPanel panel = panel();
		panel.offerModels(selection(List.of("a", "b")));
		panel.resetModels();
		assertFalse(panel.modelCombo().isEnabled());
		assertEquals("", panel.requestedModel());
	}

	@Test
	void keyFieldIsMaskedAndDefaultsComeFromTheStore() {
		store.save(SERVER_URI, "TEAM_KEY", "saved");
		ServerConnectionPanel panel = panel();
		assertTrue(panel.keyField() instanceof javax.swing.JPasswordField);
		assertEquals(0, panel.keyField().getPassword().length);
		assertEquals("TEAM_KEY", panel.envVarField().getText());
		assertTrue(panel.saveKeyBox().isSelected());
		assertEquals("Save key in my Ghidra preferences", panel.saveKeyBox().getText());
	}

	@Test
	void defaultVariableNameWhenNothingSaved() {
		ServerConnectionPanel panel = panel();
		assertEquals("EBSIM_API_KEY", panel.envVarField().getText());
		assertFalse(panel.saveKeyBox().isSelected());
	}

	@Test
	void pendingSettingsUseTheTypedKeyWithoutApplyingIt() {
		ServerConnectionPanel panel = panel();
		panel.keyField().setText("typed");
		AuthSettings pending = panel.snapshot().pendingSettings(SERVER_URI);
		assertEquals("typed", pending.savedKey());
		assertNull(store.settingsFor(SERVER_URI).savedKey());
	}

	@Test
	void applySavesOnlyWhenAsked() {
		ServerConnectionPanel panel = panel();
		panel.keyField().setText("typed");
		panel.snapshot().applyTo(SERVER_URI);
		assertFalse(store.hasSavedKey(SERVER_URI));
		assertEquals("typed", store.settingsFor(SERVER_URI).savedKey());
		panel.saveKeyBox().setSelected(true);
		panel.snapshot().applyTo(SERVER_URI);
		assertTrue(store.hasSavedKey(SERVER_URI));
	}

	@Test
	void snapshotIgnoresEditsMadeAfterItWasTaken() {
		ServerConnectionPanel panel = panel();
		panel.envVarField().setText("TEAM_KEY");
		panel.keyField().setText("verified-key");
		panel.saveKeyBox().setSelected(true);
		ServerConnectionPanel.Snapshot snapshot = panel.snapshot();
		panel.envVarField().setText("OTHER");
		panel.keyField().setText("edited-key");
		panel.saveKeyBox().setSelected(false);
		assertEquals("verified-key", snapshot.pendingSettings(SERVER_URI).savedKey());
		snapshot.applyTo(SERVER_URI);
		assertTrue(store.hasSavedKey(SERVER_URI));
		assertEquals("verified-key", store.settingsFor(SERVER_URI).savedKey());
		assertEquals("TEAM_KEY", store.settingsFor(SERVER_URI).envVarName());
		assertFalse(snapshot.toString().contains("verified-key"));
	}

	@Test
	void badVariableNameIsReportedWithoutApplying() {
		ServerConnectionPanel panel = panel();
		panel.envVarField().setText("bad name");
		assertNotNull(panel.envVarProblem());
		panel.envVarField().setText("TEAM_KEY");
		assertNull(panel.envVarProblem());
	}

	@Test
	void forgetClearsTheStoredKeyForTheServer() {
		store.save(SERVER_URI, "TEAM_KEY", "saved");
		ServerConnectionPanel panel = panel();
		panel.forgetKey();
		assertFalse(store.hasSavedKey(SERVER_URI));
		assertNull(store.settingsFor(SERVER_URI).savedKey());
		assertFalse(panel.saveKeyBox().isSelected());
		assertEquals("EBSIM_API_KEY", panel.envVarField().getText());
	}

	@Test
	void unusableTypedKeyIsReportedWithoutEchoingIt() {
		ServerConnectionPanel panel = panel();
		for (String bad : List.of("k\u201Cy", "line1\nline2", "x".repeat(9000))) {
			panel.keyField().setText(bad);
			String problem = panel.keyProblem();
			assertNotNull(problem);
			assertFalse(problem.contains(bad));
			assertTrue(problem.contains("typed key"), problem);
		}
		panel.keyField().setText("fine");
		assertNull(panel.keyProblem());
		panel.keyField().setText("");
		assertNull(panel.keyProblem());
	}

	@Test
	void keyRowsFollowTheServerOrigin() {
		URI a = URI.create("https://a.example/v1/models");
		URI b = URI.create("http://b.example:9/v1/models");
		store.save(a, "TEAM_A", "a-key");
		store.save(b, "TEAM_B", "");
		java.util.concurrent.atomic.AtomicReference<String> address =
			new java.util.concurrent.atomic.AtomicReference<>("https://a.example/v1");
		ServerConnectionPanel panel = new ServerConnectionPanel(store, address::get);
		assertEquals("TEAM_A", panel.envVarField().getText());
		assertTrue(panel.saveKeyBox().isSelected());
		panel.keyField().setText("typed-for-a");

		address.set("http://b.example:9/v1");
		panel.syncKeyRows();
		assertEquals("TEAM_B", panel.envVarField().getText());
		assertFalse(panel.saveKeyBox().isSelected());
		assertEquals(0, panel.keyField().getPassword().length);
		panel.snapshot().applyTo(b);
		assertEquals("a-key", store.settingsFor(a).savedKey());
		assertEquals("TEAM_A", store.settingsFor(a).envVarName());
		assertNull(store.settingsFor(b).savedKey());
		assertEquals("TEAM_B", store.settingsFor(b).envVarName());

		address.set("https://a.example/v1");
		panel.syncKeyRows();
		assertEquals("TEAM_A", panel.envVarField().getText());
		assertTrue(panel.saveKeyBox().isSelected());
	}

	@Test
	void pathEditsOnTheSameOriginKeepTheKeyRows() {
		java.util.concurrent.atomic.AtomicReference<String> address =
			new java.util.concurrent.atomic.AtomicReference<>(SERVER);
		ServerConnectionPanel panel = new ServerConnectionPanel(store, address::get);
		panel.envVarField().setText("EDITED");
		panel.keyField().setText("typed");
		address.set("http://127.0.0.1:8011/llm/v1");
		panel.syncKeyRows();
		assertEquals("EDITED", panel.envVarField().getText());
		assertEquals("typed", new String(panel.keyField().getPassword()));
	}

	private static java.util.function.Function<String, String> envWith(String name,
			String value) {
		return n -> n.equals(name) ? value : null;
	}

	@Test
	void typedKeyIsReportedUnusedWhileItsVariableIsSet() {
		ServerConnectionPanel panel = panel();
		panel.envVarField().setText("TEAM_KEY");
		panel.keyField().setText("typed-secret");
		String message =
			panel.snapshot().typedKeyNotUsed(SERVER_URI, envWith("TEAM_KEY", "env-secret"));
		assertNotNull(message);
		assertTrue(message.contains("TEAM_KEY"), message);
		assertTrue(message.contains("typed key"), message);
		assertFalse(message.contains("typed-secret"), message);
		assertFalse(message.contains("env-secret"), message);
	}

	@Test
	void defaultVariableAlsoOverridesATypedKeyWhereItIsSent() {
		ServerConnectionPanel panel = panel();
		panel.keyField().setText("typed-secret");
		assertNotNull(panel.snapshot().typedKeyNotUsed(SERVER_URI,
			envWith("EBSIM_API_KEY", "env-secret")));
	}

	@Test
	void typedKeyIsUsedWhenNothingOverridesIt() {
		ServerConnectionPanel panel = panel();
		panel.envVarField().setText("TEAM_KEY");
		panel.keyField().setText("typed-secret");
		assertNull(panel.snapshot().typedKeyNotUsed(SERVER_URI, envWith("OTHER", "x")));
		assertNull(panel.snapshot().typedKeyNotUsed(SERVER_URI, envWith("TEAM_KEY", "  ")));
		// The default variable is never sent over plain http to another host, so it does not
		// override a key typed for one.
		URI plainRemote = URI.create("http://gpu.example:8000/v1/models");
		ServerConnectionPanel remote =
			new ServerConnectionPanel(store, () -> "http://gpu.example:8000/v1");
		remote.keyField().setText("typed-secret");
		assertNull(remote.snapshot().typedKeyNotUsed(plainRemote,
			envWith("EBSIM_API_KEY", "env-secret")));
	}

	@Test
	void noTypedKeyMeansNothingToReport() {
		ServerConnectionPanel panel = panel();
		panel.envVarField().setText("TEAM_KEY");
		assertNull(panel.snapshot().typedKeyNotUsed(SERVER_URI, envWith("TEAM_KEY", "env")));
	}

	@Test
	void addressEditResetsThePicker() {
		ServerConnectionPanel panel = panel();
		panel.offerModels(selection(List.of("a", "b")));
		panel.addressEdited();
		assertEquals(0, panel.modelCombo().getItemCount());
	}

	@Test
	void syncOnTheSameOriginKeepsTheVerifiedModel() {
		ServerConnectionPanel panel = panel();
		panel.offerModels(selection(List.of("a", "b")));
		panel.modelCombo().setSelectedItem("b");
		panel.syncKeyRows();
		assertEquals("b", panel.requestedModel());
	}

	@Test
	void editingHostOrPortKeepsTheKeyRowsWhileTyping() {
		AtomicReference<String> address = new AtomicReference<>("http://10.0.0.5:801");
		ServerConnectionPanel panel = new ServerConnectionPanel(store, address::get);
		panel.envVarField().setText("TEAM_KEY");
		panel.keyField().setText("typed");
		panel.saveKeyBox().setSelected(true);
		for (String typed : List.of("http://10.0.0.5:8011", "http://10.0.0.", "http://10.0.0.6")) {
			address.set(typed);
			panel.addressEdited();
			assertEquals("TEAM_KEY", panel.envVarField().getText(), typed);
			assertEquals("typed", new String(panel.keyField().getPassword()), typed);
			assertTrue(panel.saveKeyBox().isSelected(), typed);
		}
	}

	@Test
	void typedKeyStaysWithItsOriginAndComesBackOnReturn() {
		URI b = URI.create("http://b.example:9/v1/models");
		store.save(b, "TEAM_B", "b-key");
		AtomicReference<String> address = new AtomicReference<>("https://a.example/v1");
		ServerConnectionPanel panel = new ServerConnectionPanel(store, address::get);
		panel.envVarField().setText("TEAM_A");
		panel.keyField().setText("typed-for-a");
		panel.saveKeyBox().setSelected(true);

		address.set("http://b.example:9/v1");
		panel.addressEdited();
		panel.syncKeyRows();
		assertEquals("TEAM_B", panel.envVarField().getText());
		assertEquals(0, panel.keyField().getPassword().length);
		assertTrue(panel.saveKeyBox().isSelected());
		String note = panel.keyNote().getText();
		assertTrue(note.contains("a.example:443"), note);
		assertFalse(note.contains("typed-for-a"), note);

		address.set("https://a.example/v1");
		panel.addressEdited();
		panel.syncKeyRows();
		assertEquals("TEAM_A", panel.envVarField().getText());
		assertEquals("typed-for-a", new String(panel.keyField().getPassword()));
		assertTrue(panel.saveKeyBox().isSelected());
		assertTrue(panel.keyNote().getText().isBlank(), panel.keyNote().getText());
		assertEquals("b-key", store.settingsFor(b).savedKey());
	}

	@Test
	void readingTheRowsFollowsTheCurrentAddressEvenWithoutFocusLoss() {
		URI b = URI.create("http://b.example:9/v1/models");
		AtomicReference<String> address = new AtomicReference<>("https://a.example/v1");
		ServerConnectionPanel panel = new ServerConnectionPanel(store, address::get);
		panel.keyField().setText("typed-for-a");
		address.set("http://b.example:9/v1");
		panel.addressEdited();
		// OK pressed with Enter in the address field: the key typed for a must not go to b.
		ServerConnectionPanel.Snapshot snapshot = panel.snapshot();
		assertNull(snapshot.pendingSettings(b).savedKey());
		snapshot.applyTo(b);
		assertNull(store.settingsFor(b).savedKey());
	}

	@Test
	void builtinModeHidesTheKeyNoteAndKeepsTheRemoteRows() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var address = new AtomicReference<>(SERVER);
			var panel = new ServerConnectionPanel(store, address::get);
			panel.keyField().setText("typed-for-remote");
			int remoteHeight = panel.requiredHeight(480);
			address.set("");
			panel.setRemoteEnabled(false);
			panel.syncKeyRows();
			assertFalse(panel.keyNote().isVisible());
			assertTrue(panel.requiredHeight(480) < remoteHeight);

			address.set(SERVER);
			panel.setRemoteEnabled(true);
			panel.syncKeyRows();
			assertTrue(panel.keyNote().isVisible());
			assertEquals("typed-for-remote", new String(panel.keyField().getPassword()));
		});
	}

	@Test
	void untouchedRowsLeaveNoNoteBehind() {
		AtomicReference<String> address = new AtomicReference<>("https://a.example/v1");
		ServerConnectionPanel panel = new ServerConnectionPanel(store, address::get);
		address.set("http://b.example:9/v1");
		panel.syncKeyRows();
		assertTrue(panel.keyNote().getText().isBlank(), panel.keyNote().getText());
	}

	@Test
	void retainedKeyNoteIsFullyVisibleAtDefaultWidth() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			for (Dimension size : List.of(ConfigureDatabaseLayout.preferredDialogSize(),
					ConfigureDatabaseLayout.minimumDialogSize())) {
				for (String origin : List.of("http://127.0.0.1:8042",
						"https://embedding-inference-server.research-department.example.org:8443",
						"https://" + ("a".repeat(63) + ".").repeat(3) + "b".repeat(61))) {
					JTextField address = new JTextField(origin, 34);
					ServerConnectionPanel panel = new ServerConnectionPanel(store, address::getText);
					JButton test = new JButton("Test server");
					JButton ok = new JButton("OK");
					JButton cancel = new JButton("Cancel");
					JPanel content = dialogContent(address, panel, test, ok, cancel);
					// Decoration allowance from the archived macOS capture; no native peer.
					content.setSize(size.width, Math.max(size.height - 31,
						ConfigureDatabaseLayout.requiredContentHeight(content, size.width)));
					layoutTree(content);
					layoutTree(content);
					int blankHeight = panel.keyNote().getHeight();
					panel.keyField().setText("layout-test-secret");
					address.setText("https://other.example");
					panel.syncKeyRows();
					content.setSize(size.width, Math.max(content.getHeight(),
						ConfigureDatabaseLayout.requiredContentHeight(content, size.width)));
					layoutTree(content);
					layoutTree(content);
					JComponent note = panel.keyNote();
					String text = panel.keyNote().getText();
					assertTrue(text.endsWith("returns if you change the address back."));
					assertFalse(text.contains("layout-test-secret"));
					assertFullyVisible(note, text);
					for (Component row : panel.getComponents()) {
						assertContainedToRoot(row, content);
					}
					for (Component button : List.of(test, ok, cancel)) {
						assertContainedToRoot(button, content);
					}
					assertContainedToRoot(address, content);
					address.setText(origin);
					panel.syncKeyRows();
					content.setSize(size.width, Math.max(content.getHeight(),
						ConfigureDatabaseLayout.requiredContentHeight(content, size.width)));
					layoutTree(content);
					layoutTree(content);
					assertTrue(panel.keyNote().getText().isBlank());
					assertEquals(blankHeight, panel.keyNote().getHeight());
					assertEquals("layout-test-secret", new String(panel.keyField().getPassword()));
				}
			}
		});
	}

	@Test
	void heightMeasurementDoesNotReadSecretsOrSynchronizeConnectionState() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			java.util.concurrent.atomic.AtomicBoolean measuring =
				new java.util.concurrent.atomic.AtomicBoolean();
			AtomicReference<String> address = new AtomicReference<>("https://original.example");
			ServerConnectionPanel connection = new ServerConnectionPanel(store, () -> {
				assertFalse(measuring.get(), "Sizing must not resolve the current address");
				return address.get();
			});
			javax.swing.text.PlainDocument secret = new javax.swing.text.PlainDocument() {
				@Override
				public String getText(int offset, int length)
						throws javax.swing.text.BadLocationException {
					assertFalse(measuring.get(), "Sizing must not extract password text");
					return super.getText(offset, length);
				}

				@Override
				public void getText(int offset, int length, javax.swing.text.Segment segment)
						throws javax.swing.text.BadLocationException {
					assertFalse(measuring.get(), "Sizing must not extract password characters");
					super.getText(offset, length, segment);
				}
			};
			connection.keyField().setDocument(secret);
			connection.keyField().setText("unread-layout-secret");
			connection.envVarField().setText("LAYOUT_TEST_KEY");
			connection.saveKeyBox().setSelected(true);
			JPanel content = dialogContent(new JTextField(address.get()), connection,
				new JButton("Test server"), new JButton("OK"), new JButton("Cancel"));
			javax.swing.text.Document noteDocument = connection.keyNote().getDocument();
			String note = connection.keyNote().getText();
			java.util.Map<String, String> preferences = java.util.Map.copyOf(node.values());
			address.set("http://other.example:8046");
			ConfigureDatabaseLayoutTest.fontTree(content, new java.awt.Font(java.awt.Font.DIALOG,
				java.awt.Font.PLAIN, 20));
			measuring.set(true);
			try {
				for (int width : new int[] { 1400, 704, 612, 1400, 612 }) {
					for (int repeat = 0; repeat < 3; repeat++) {
						int height = ConfigureDatabaseLayout.requiredContentHeight(content, width);
						content.setSize(width, height);
						layoutTree(content);
					}
				}
			}
			finally {
				measuring.set(false);
			}
			assertSame(secret, connection.keyField().getDocument());
			assertSame(noteDocument, connection.keyNote().getDocument());
			assertEquals(note, connection.keyNote().getText());
			assertEquals("unread-layout-secret", new String(connection.keyField().getPassword()));
			assertEquals("LAYOUT_TEST_KEY", connection.envVarField().getText());
			assertTrue(connection.saveKeyBox().isSelected());
			assertEquals(preferences, node.values());
		});
	}

	private static void layoutTree(Container container) {
		container.doLayout();
		for (Component child : container.getComponents()) {
			if (child instanceof Container nested) {
				layoutTree(nested);
			}
		}
	}

	private static JPanel dialogContent(JTextField address, ServerConnectionPanel connection,
			JButton test, JButton ok, JButton cancel) {
		JComboBox<String> directories = new JComboBox<>();
		directories.setEditable(true);
		directories.setPrototypeDisplayValue("/path/to/embedding-bsim/database/directory/with-room");
		JPanel directory = new JPanel(new BorderLayout(6, 0));
		directory.add(directories, BorderLayout.CENTER);
		directory.add(new JButton("Browse..."), BorderLayout.EAST);
		JTextArea summary = new JTextArea("Database selection is remembered for this Ghidra " +
			"user/tool. Project default: not set. Use Database Status to verify the active " +
			"database and stored data sources.");
		summary.setEditable(false);
		summary.setOpaque(false);
		summary.setLineWrap(true);
		summary.setWrapStyleWord(true);
		summary.setRows(3);
		return ConfigureDatabaseLayout.content(directory, new javax.swing.JRadioButton("Server URL", true),
			new javax.swing.JRadioButton("Run the model with Ghidra"), address, new JLabel(" "),
			connection, summary, test, ok, cancel);
	}

	private static void assertContainedToRoot(Component child, Container root) {
		while (child != root) {
			Container parent = child.getParent();
			assertNotNull(parent);
			assertTrue(child.getWidth() > 0 && child.getHeight() > 0);
			assertTrue(new Rectangle(0, 0, parent.getWidth(), parent.getHeight())
				.contains(child.getBounds()), "Clipped " + child.getClass().getSimpleName() +
				": " + child.getBounds() + " in " + parent.getSize());
			child = parent;
		}
	}

	private static void assertFullyVisible(JComponent note, String text) {
		Rectangle visible = new Rectangle(0, 0, note.getWidth(), note.getHeight());
		if (note instanceof JLabel label) {
			String painted = SwingUtilities.layoutCompoundLabel(label,
				label.getFontMetrics(label.getFont()), text, null, label.getVerticalAlignment(),
				label.getHorizontalAlignment(), label.getVerticalTextPosition(),
				label.getHorizontalTextPosition(), visible, new Rectangle(), new Rectangle(), 0);
			assertEquals(text, painted, "The retained-key note must not be ellipsized");
		}
		else {
			JTextComponent area = (JTextComponent) note;
			assertFalse(area.isEditable());
			try {
				for (int offset = 0; offset < text.length(); offset++) {
					Rectangle2D glyph = area.modelToView2D(offset);
					assertNotNull(glyph);
					assertTrue(visible.contains(glyph), "Clipped note at character " + offset + ": " + glyph);
				}
			}
			catch (javax.swing.text.BadLocationException e) {
				throw new AssertionError(e);
			}
		}
	}

	@Test
	void forgetDropsTheTypedKeyKeptForTheServer() {
		AtomicReference<String> address = new AtomicReference<>("https://a.example/v1");
		ServerConnectionPanel panel = new ServerConnectionPanel(store, address::get);
		panel.keyField().setText("typed-for-a");
		address.set("http://b.example:9/v1");
		panel.syncKeyRows();
		address.set("https://a.example/v1");
		panel.syncKeyRows();
		panel.forgetKey();
		address.set("http://b.example:9/v1");
		panel.syncKeyRows();
		address.set("https://a.example/v1");
		panel.syncKeyRows();
		assertEquals(0, panel.keyField().getPassword().length);
	}
}
