package ghidra.features.bsim.embedding.ui;

import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Insets;
import java.awt.LayoutManager;
import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import ghidra.features.bsim.embedding.model.EmbeddingServerMetadata;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.model.ServerAuth.AuthSettings;
import ghidra.features.bsim.embedding.model.ServerCheckException;

/**
 * The Configure Database rows for which model to use and how to authenticate: a Model picker
 * (filled by Test server) and an API key section (environment variable name, masked key, save
 * checkbox). The key is only ever read from the password field into {@link ApiKeyStore}; it is
 * never shown, logged or put in a status line.
 */
public final class ServerConnectionPanel extends JPanel {

	private final ApiKeyStore store;
	private final Supplier<String> serverAddress;
	private final JLabel modelLabel = new JLabel("Model:");
	private final JLabel variableLabel = new JLabel("API key variable:");
	private final JLabel keyLabel = new JLabel("API key:");
	private final JComboBox<String> modelCombo = new JComboBox<>();
	private final JTextField envVarField = new JTextField(16);
	private final JPasswordField keyField = new JPasswordField(20);
	private final JCheckBox saveKeyBox = new JCheckBox("Save key in my Ghidra preferences");
	private final JButton forgetButton = new JButton("Forget key");
	private final List<Component> keyActions;
	private boolean remoteEnabled = true;
	private boolean modelChoicesAvailable;
	private boolean updatingRows;
	/** Says where a key typed for another address went; never shows the key. */
	private final JTextArea keyNote = new JTextArea(" ") {
		@Override
		public Dimension getPreferredSize() {
			// The wrapped note takes its width from the row, not its previous allocation.
			return new Dimension(1, ConfigureDatabaseLayout.textHeight(this,
				noteWidth(ServerConnectionPanel.this.getWidth())));
		}
	};
	/** The origin the key rows were loaded for; null when the address does not parse. */
	private String loadedOrigin;
	/** The variable name and save choice as loaded, to tell whether the user edited the rows. */
	private String loadedEnvVarName;
	private boolean loadedSaveKey;
	/**
	 * Key rows the user edited for an origin and then left by changing the address, restored on
	 * return. In memory for this dialog only.
	 */
	private final Map<String, Rows> keptRows = new HashMap<>();

	/** Edited key rows kept for an origin; {@code toString()} never shows the key. */
	private record Rows(String envVarName, String typedKey, boolean saveKey) {
		@Override
		public String toString() {
			return "Rows[envVarName=" + envVarName + ", saveKey=" + saveKey + "]";
		}
	}

	/**
	 * @param store where API key settings live
	 * @param serverAddress the dialog's current server address text
	 */
	public ServerConnectionPanel(ApiKeyStore store, Supplier<String> serverAddress) {
		this(store, serverAddress, true);
	}

	/**
	 * @param store where API key settings live
	 * @param serverAddress the dialog's current server address text
	 * @param allowForget whether the dialog allows immediate deletion of shared credentials
	 */
	public ServerConnectionPanel(ApiKeyStore store, Supplier<String> serverAddress,
			boolean allowForget) {
		super();
		setLayout(new ConnectionLayout());
		this.store = store;
		this.serverAddress = serverAddress;
		modelCombo.setEnabled(false);
		modelCombo.setMaximumRowCount(12);
		modelCombo.setPrototypeDisplayValue("a-model-name-of-reasonable-length");
		modelCombo.setToolTipText("Test server lists the models the server offers. " +
			"Choose one when it offers several.");
		envVarField.setToolTipText("Environment variable that holds the key. When it is set, " +
			"it wins over a typed or saved key.");
		keyField.setToolTipText("Leave blank to keep the key already in use for this server.");
		saveKeyBox.setToolTipText("Without this, a typed key is used until Ghidra exits.");
		keyActions = allowForget ? List.of(saveKeyBox, forgetButton) : List.of(saveKeyBox);
		if (allowForget) {
			forgetButton.setToolTipText("Forget the saved and session key for this server.");
			forgetButton.addActionListener(e -> forgetKey());
		}
		keyNote.setEditable(false);
		keyNote.setOpaque(false);
		keyNote.setFont(UIManager.getFont("Label.font"));
		keyNote.setLineWrap(true);
		keyNote.setWrapStyleWord(true);
		loadSettings();
		layoutRows();
	}

	private void layoutRows() {
		// Keep insertion order and parents stable across every width and font transition.
		add(modelLabel);
		add(modelCombo);
		add(variableLabel);
		add(envVarField);
		add(keyLabel);
		add(keyField);
		keyActions.forEach(this::add);
		add(keyNote);
	}

	void setRemoteEnabled(boolean enabled) {
		remoteEnabled = enabled;
		setEnabled(enabled);
		for (Component row : getComponents()) {
			row.setEnabled(enabled);
		}
		modelCombo.setEnabled(enabled && modelChoicesAvailable);
		keyNote.setVisible(enabled);
		revalidate();
	}

	private static final int HORIZONTAL_GAP = 6;
	private static final int ROW_INSET = 2;

	private int labelWidth() {
		return Math.max(modelLabel.getPreferredSize().width,
			Math.max(variableLabel.getPreferredSize().width, keyLabel.getPreferredSize().width));
	}

	private int noteWidth(int width) {
		Insets insets = getInsets();
		return Math.max(1, width - insets.left - insets.right - labelWidth() -
			2 * HORIZONTAL_GAP);
	}

	private record Placement(Component component, int x, int y, int width, int height) {
		void apply() {
			component.setBounds(x, y, width, height);
		}
	}

	private record Geometry(List<Placement> placements, int height) {}

	/** Current metrics decide all row breaks, without touching live bounds or auth state. */
	private Geometry geometry(int width) {
		Insets insets = getInsets();
		int label = labelWidth();
		int inputX = insets.left + label + HORIZONTAL_GAP;
		int available = noteWidth(width);
		int actionsWidth = keyActionsWidth();
		int actionsHeight = keyActions.stream().mapToInt(action -> action.getPreferredSize().height)
			.max().orElseThrow();
		boolean compact = available >= keySize(false).width +
			HORIZONTAL_GAP + actionsWidth;
		List<Placement> placements = new ArrayList<>();
		int y = insets.top;
		y = inputRow(placements, modelLabel, modelCombo, insets.left, inputX, available, y);
		y = inputRow(placements, variableLabel, envVarField, insets.left, inputX, available, y);
		if (compact) {
			int fieldWidth = available - actionsWidth - HORIZONTAL_GAP;
			int height = Math.max(Math.max(keyLabel.getPreferredSize().height,
				keySize(false).height), actionsHeight);
			place(placements, keyLabel, insets.left, y, label, height);
			place(placements, keyField, inputX, y, fieldWidth, height);
			placeActions(placements, inputX + fieldWidth + HORIZONTAL_GAP, y, height);
			y += height + 2 * ROW_INSET;
		}
		else {
			y = inputRow(placements, keyLabel, keyField, insets.left, inputX, available, y);
			if (actionsWidth <= available) {
				placeActions(placements, inputX, y, actionsHeight);
				y += actionsHeight + 2 * ROW_INSET;
			}
			else {
				for (Component action : keyActions) {
					Dimension size = action.getPreferredSize();
					int x = size.width <= available ? inputX : insets.left;
					place(placements, action, x, y, size.width, size.height);
					y += size.height + 2 * ROW_INSET;
				}
			}
		}
		if (keyNote.isVisible()) {
			int noteHeight = ConfigureDatabaseLayout.textHeight(keyNote, available);
			placements.add(new Placement(keyNote, inputX, y + ROW_INSET, available, noteHeight));
			y += noteHeight + 2 * ROW_INSET;
		}
		return new Geometry(List.copyOf(placements), y + insets.bottom);
	}

	private int keyActionsWidth() {
		return keyActions.stream().mapToInt(action -> action.getPreferredSize().width).sum() +
			(keyActions.size() - 1) * HORIZONTAL_GAP;
	}

	private void placeActions(List<Placement> placements, int x, int y, int rowHeight) {
		for (Component action : keyActions) {
			int width = action.getPreferredSize().width;
			place(placements, action, x, y, width, rowHeight);
			x += width + HORIZONTAL_GAP;
		}
	}

	private Dimension preferredSize(Component component) {
		return component == keyField ? keySize(false) : component.getPreferredSize();
	}

	private Dimension keySize(boolean minimum) {
		if (minimum ? keyField.isMinimumSizeSet() : keyField.isPreferredSizeSet()) {
			return minimum ? keyField.getMinimumSize() : keyField.getPreferredSize();
		}
		// A font-invalidated Swing text view may inspect its document even for sizing.
		// Measure the current presentation on an empty field, never the live password view.
		JPasswordField metrics = new JPasswordField(keyField.getColumns());
		metrics.setFont(keyField.getFont());
		metrics.setBorder(keyField.getBorder());
		metrics.setMargin(keyField.getMargin());
		metrics.setEchoChar(keyField.getEchoChar());
		metrics.setComponentOrientation(keyField.getComponentOrientation());
		return minimum ? metrics.getMinimumSize() : metrics.getPreferredSize();
	}

	private int inputRow(List<Placement> placements, Component label, Component input,
			int labelX, int inputX, int width, int y) {
		int height = Math.max(label.getPreferredSize().height, preferredSize(input).height);
		place(placements, label, labelX, y, label.getPreferredSize().width, height);
		place(placements, input, inputX, y, width, height);
		return y + height + 2 * ROW_INSET;
	}

	private void place(List<Placement> placements, Component component, int x, int y,
			int width, int rowHeight) {
		int height = preferredSize(component).height;
		placements.add(new Placement(component, x,
			y + ROW_INSET + (rowHeight - height) / 2, width, height));
	}

	int requiredHeight(int width) {
		return geometry(width).height();
	}

	private final class ConnectionLayout implements LayoutManager {
		@Override
		public void addLayoutComponent(String name, Component component) {}

		@Override
		public void removeLayoutComponent(Component component) {}

		@Override
		public Dimension preferredLayoutSize(Container parent) {
			Insets insets = getInsets();
			int input = Math.max(modelCombo.getPreferredSize().width,
				Math.max(envVarField.getPreferredSize().width, keySize(false).width +
					keyActionsWidth() + HORIZONTAL_GAP));
			int width = insets.left + labelWidth() + input + 2 * HORIZONTAL_GAP + insets.right;
			return new Dimension(width, requiredHeight(width));
		}

		@Override
		public Dimension minimumLayoutSize(Container parent) {
			Insets insets = getInsets();
			int input = Math.max(modelCombo.getMinimumSize().width,
				Math.max(envVarField.getMinimumSize().width, keySize(true).width));
			int width = Math.max(labelWidth() + input + 2 * HORIZONTAL_GAP,
				keyActions.stream().mapToInt(action -> action.getPreferredSize().width)
					.max().orElseThrow() +
					HORIZONTAL_GAP) + insets.left + insets.right;
			return new Dimension(width, requiredHeight(width));
		}

		@Override
		public void layoutContainer(Container parent) {
			for (Placement placement : geometry(parent.getWidth()).placements()) {
				placement.apply();
			}
		}
	}

	/**
	 * Loads the key rows for the current server: rows kept from an earlier visit in this dialog,
	 * else the variable name and saved-key state from the store.
	 */
	private void loadSettings() {
		URI server = currentServer();
		loadedOrigin = server == null ? null : ServerAuth.origin(server);
		loadedEnvVarName =
			server == null ? ServerAuth.DEFAULT_ENV_VAR : store.envVarNameFor(server);
		loadedSaveKey = server != null && store.hasSavedKey(server);
		Rows kept = loadedOrigin == null ? null : keptRows.remove(loadedOrigin);
		envVarField.setText(kept == null ? loadedEnvVarName : kept.envVarName());
		keyField.setText(kept == null ? "" : kept.typedKey());
		saveKeyBox.setSelected(kept == null ? loadedSaveKey : kept.saveKey());
	}

	/** True when the user changed the key rows since they were loaded. */
	private boolean rowsEdited() {
		return keyField.getDocument().getLength() > 0 ||
			!envVarField.getText().equals(loadedEnvVarName) ||
			saveKeyBox.isSelected() != loadedSaveKey;
	}

	/** The model to ask the server for; blank lets the server's only model be used. */
	public String requestedModel() {
		Object selected = modelCombo.getSelectedItem();
		return selected == null ? "" : selected.toString();
	}

	/** Observes edits to the model and auth draft, including edits that are later reverted. */
	public void addDraftEditListener(Runnable edited) {
		DocumentListener listener = new DocumentListener() {
			@Override
			public void insertUpdate(DocumentEvent event) {
				draftEdited(edited);
			}

			@Override
			public void removeUpdate(DocumentEvent event) {
				draftEdited(edited);
			}

			@Override
			public void changedUpdate(DocumentEvent event) {
				draftEdited(edited);
			}
		};
		envVarField.getDocument().addDocumentListener(listener);
		keyField.getDocument().addDocumentListener(listener);
		saveKeyBox.addItemListener(event -> draftEdited(edited));
		modelCombo.addItemListener(event -> draftEdited(edited));
	}

	private void draftEdited(Runnable edited) {
		if (!updatingRows) {
			edited.run();
		}
	}

	private void updateRows(Runnable update) {
		updatingRows = true;
		try {
			update.run();
		}
		finally {
			updatingRows = false;
		}
	}

	/** Clears the picker, for example when the server address changes. */
	public void resetModels() {
		updateRows(() -> {
			modelCombo.removeAllItems();
			setModelChoicesAvailable(false);
		});
	}

	private void setModelChoicesAvailable(boolean available) {
		modelChoicesAvailable = available;
		modelCombo.setEnabled(remoteEnabled && available);
	}

	/**
	 * Fills the picker from a model-selection failure and keeps a still-listed choice selected.
	 *
	 * @return false (and the picker untouched) when the failure is not about choosing a model
	 */
	public boolean offerModels(ServerCheckException e) {
		List<String> offered = e.offeredModels();
		if (offered.isEmpty()) {
			return false;
		}
		String previous = requestedModel();
		updateRows(() -> {
			modelCombo.removeAllItems();
			for (String model : offered) {
				modelCombo.addItem(model);
			}
			modelCombo.setSelectedIndex(offered.contains(previous) ? offered.indexOf(previous) : -1);
			setModelChoicesAvailable(true);
		});
		return true;
	}

	/** Shows the model a successful check used; a single-model server's model is read-only. */
	public void showVerified(EmbeddingServerMetadata metadata) {
		updateRows(() -> {
			if (modelChoicesAvailable && modelCombo.getItemCount() > 1) {
				modelCombo.setSelectedItem(metadata.modelId());
			}
			else {
				modelCombo.removeAllItems();
				modelCombo.addItem(metadata.modelId());
				modelCombo.setSelectedIndex(0);
				setModelChoicesAvailable(false);
			}
		});
	}

	/** A message when the variable name is unusable, else null. Never echoes the name. */
	public String envVarProblem() {
		syncKeyRows();
		String name = envVarField.getText().trim();
		if (name.isEmpty() || ServerAuth.isValidEnvVarName(name)) {
			return null;
		}
		return "The API key variable must be an environment variable name " +
			"(letters, digits, underscore).";
	}

	/** A message when the typed key cannot be sent, else null. Never echoes the key. */
	public String keyProblem() {
		syncKeyRows();
		String key = typedKey().strip();
		if (key.isEmpty()) {
			return null;
		}
		try {
			ServerAuth.checkKey(key, "The typed key");
			return null;
		}
		catch (IllegalArgumentException e) {
			return e.getMessage();
		}
	}

	/**
	 * Call on every edit of the server address: clears the model picker. The key rows are left
	 * alone while the user types; {@link #syncKeyRows()} moves them to the new server.
	 */
	public void addressEdited() {
		resetModels();
	}

	/**
	 * Makes the key rows belong to the server the address now names. Call when the address field
	 * loses focus; every read of the rows calls it too, so rows typed for one server never apply
	 * to another. When the server's origin changed, rows the user edited are kept for the old
	 * origin (restored on return, with a note saying so) and the new origin's rows load.
	 */
	public void syncKeyRows() {
		URI server = currentServer();
		String origin = server == null ? null : ServerAuth.origin(server);
		if (java.util.Objects.equals(origin, loadedOrigin)) {
			return;
		}
		String left = loadedOrigin;
		boolean keptTypedKey = false;
		if (left != null && rowsEdited()) {
			String typed = typedKey();
			keptRows.put(left, new Rows(envVarField.getText(), typed, saveKeyBox.isSelected()));
			keptTypedKey = !typed.isBlank();
		}
		updateRows(this::loadSettings);
		keyNote.setText(keptTypedKey
				? "The key typed for " + hostPort(left) + " is kept for that address; it " +
					"returns if you change the address back."
				: " ");
	}

	private static String hostPort(String origin) {
		int scheme = origin.indexOf("://");
		return scheme < 0 ? origin : origin.substring(scheme + 3);
	}

	/**
	 * The API key fields as they are right now. A check that runs in the background should work
	 * from one snapshot, so edits made while it runs cannot change what is applied afterwards.
	 * The snapshot holds the effective checked settings, so keep it only as long as the check; its
	 * {@code toString()} never shows the key.
	 */
	public record Snapshot(ApiKeyStore.CheckedSettings checked, boolean typedKeyPresent,
			boolean saveKey) {

		/** The settings Test server should use, without applying them. */
		public AuthSettings pendingSettings(URI server) {
			return checked.settingsFor(server);
		}

		/**
		 * A message when a key was typed but the environment variable EBSim reads for this
		 * server is set: the variable wins, so the typed key would be neither sent nor verified
		 * and must not be saved. Null otherwise. Names the variable, never a key.
		 */
		public String typedKeyNotUsed(URI server, Function<String, String> env) {
			if (!typedKeyPresent) {
				return null;
			}
			AuthSettings pending = pendingSettings(server);
			if (!ServerAuth.keyFromEnvironment(server, env, pending)) {
				return null;
			}
			String name = ServerAuth.envVarNameFor(pending);
			return "The environment variable " + name + " is set, and EBSim uses it for this " +
				"server instead of the typed key, so the typed key was not checked or saved. " +
				"Clear the API key field to use " + name + ", or unset " + name +
				" and restart Ghidra to use the typed key.";
		}

		/** Applies the exact checked settings (OK), or returns false after an origin action. */
		public boolean applyTo(URI server) {
			return checked.applyTo(server, saveKey);
		}

		/** Writes the database for the checked origin before publishing these settings. */
		public boolean applyTo(URI server, ApiKeyStore.ConfigurationWrite configuration)
				throws IOException {
			return checked.applyTo(server, saveKey, configuration);
		}

		/** Whether no explicit store action for this origin has intervened. */
		public boolean isCurrent() {
			return checked.isCurrent();
		}

		@Override
		public String toString() {
			return "Snapshot[saveKey=" + saveKey + "]";
		}
	}

	/** Captures the API key fields now, for the server the address names. */
	public Snapshot snapshot() {
		syncKeyRows();
		String typed = typedKey();
		return new Snapshot(store.capture(currentServer(), envVarField.getText(), typed),
			!typed.isBlank(), saveKeyBox.isSelected());
	}

	/** Forgets the saved and session key for the current server and resets the key fields. */
	public void forgetKey() {
		if (!keyActions.contains(forgetButton)) {
			return;
		}
		syncKeyRows();
		URI server = currentServer();
		if (server != null) {
			store.clear(server);
			keptRows.remove(ServerAuth.origin(server));
		}
		keyField.setText("");
		keyNote.setText(" ");
		loadSettings();
	}

	private String typedKey() {
		char[] typed = keyField.getPassword();
		try {
			return new String(typed);
		}
		finally {
			java.util.Arrays.fill(typed, '\0');
		}
	}

	private URI currentServer() {
		String address = serverAddress.get();
		if (address == null || address.isBlank()) {
			return null;
		}
		try {
			return ModelServerEmbeddingProvider.normalizeModelsUri(address);
		}
		catch (IllegalArgumentException e) {
			return null;
		}
	}

	JTextArea keyNote() {
		return keyNote;
	}

	JComboBox<String> modelCombo() {
		return modelCombo;
	}

	JTextField envVarField() {
		return envVarField;
	}

	JPasswordField keyField() {
		return keyField;
	}

	JCheckBox saveKeyBox() {
		return saveKeyBox;
	}
}
