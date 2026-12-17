package ghidra.features.bsim.embedding.ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Window;
import java.awt.event.MouseEvent;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;
import java.util.function.Supplier;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;

import ghidra.features.bsim.embedding.engine.CacheCleaner;
import ghidra.features.bsim.embedding.engine.EngineCache;
import ghidra.features.bsim.embedding.engine.EngineDefaults;
import ghidra.features.bsim.embedding.engine.EngineManifest;
import ghidra.features.bsim.embedding.engine.EngineSettings;
import ghidra.features.bsim.embedding.engine.EngineStatus;
import ghidra.features.bsim.embedding.engine.EngineStop;
import ghidra.util.Msg;

/** Displays and manages the user's built-in engine cache and preferences. */
public final class BuiltinEngineDialog extends JDialog {
	private static final int STOP_WAIT_MILLIS = 30_000;
	private static BuiltinEngineDialog instance;
	private static boolean opening;
	private final Content content;
	private final Timer timer = new Timer(3000, e -> poll());
	private EngineCache cache;
	private SwingWorker<?, ?> worker;
	private SwingWorker<Snapshot, Void> poll;
	private boolean refreshPending;
	private boolean confirmingStop;
	private Supplier<DatabaseSources> databases;
	private final EngineStopAction stopAction = new EngineStopAction(STOP_WAIT_MILLIS, this::finishStop);

	public record DatabaseSources(List<String> directories, Path projectSpec) {
		public DatabaseSources {
			directories = List.copyOf(directories);
		}
	}

	public static void showDialog(Component parent, Supplier<DatabaseSources> databases) {
		if (!SwingUtilities.isEventDispatchThread()) {
			SwingUtilities.invokeLater(() -> showDialog(parent, databases));
			return;
		}
		if (instance != null && instance.isDisplayable()) {
			instance.databases = databases;
			instance.toFront();
			instance.requestFocus();
			return;
		}
		if (opening) {
			return;
		}
		opening = true;
		new SwingWorker<LoadedSettings, Void>() {
			@Override
			protected LoadedSettings doInBackground() throws IOException {
				EngineSettings settings = EngineSettings.load();
				return new LoadedSettings(settings, new EngineCache(settings.cacheFolder()));
			}

			@Override
			protected void done() {
				opening = false;
				try {
					instance = new BuiltinEngineDialog(parent, get(), databases);
					instance.setVisible(true);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				catch (ExecutionException e) {
					Msg.showError(BuiltinEngineDialog.class, parent, "Built-in Engine",
						settingsError("Could not load engine settings", e.getCause()));
				}
			}
		}.execute();
	}

	private record LoadedSettings(EngineSettings settings, EngineCache cache) {}

	private BuiltinEngineDialog(Component parent, LoadedSettings loaded,
			Supplier<DatabaseSources> databases) {
		super(parent instanceof Window window ? window : SwingUtilities.getWindowAncestor(parent),
			"Built-in Engine", ModalityType.MODELESS);
		cache = loaded.cache();
		this.databases = databases;
		content = new Content(loaded.settings(), cache.root());
		content.save.addActionListener(e -> saveSettings());
		content.refresh.addActionListener(e -> refresh());
		content.openLog.addActionListener(e -> openLog());
		content.stop.addActionListener(e -> confirmStop());
		content.delete.addActionListener(e -> confirmDelete());
		content.close.addActionListener(e -> dispose());
		setContentPane(content);
		setDefaultCloseOperation(DISPOSE_ON_CLOSE);
		pack();
		Insets insets = getInsets();
		Dimension min = minimumContentSize();
		setMinimumSize(new Dimension(min.width + insets.left + insets.right,
			min.height + insets.top + insets.bottom));
		setLocationRelativeTo(parent);
		refresh();
		timer.start();
	}

	@Override
	public void dispose() {
		timer.stop();
		stopAction.close();
		if (instance == this) {
			instance = null;
		}
		if (poll != null) {
			poll.cancel(true);
		}
		super.dispose();
	}

	private record Snapshot(List<EngineStatus.Display> engines, long cacheBytes, String cacheError) {}

	private void refresh() {
		refreshPending = true;
		poll();
	}

	private void poll() {
		if (poll != null || worker != null || confirmingStop || !isDisplayable()) {
			return;
		}
		refreshPending = false;
		EngineCache current = cache;
		poll = new SwingWorker<Snapshot, Void>() {
			@Override
			protected Snapshot doInBackground() throws IOException {
				var engines = EngineStatus.scanForDisplay(current);
				if (isCancelled()) {
					return null;
				}
				try {
					return new Snapshot(engines, CacheCleaner.sizeBytes(current), null);
				}
				catch (IOException | SecurityException e) {
					return new Snapshot(engines, 0, errorMessage("Could not read cache size", e));
				}
			}

			@Override
			protected void done() {
				if (poll != this) {
					return;
				}
				poll = null;
				if (isCancelled() || !isDisplayable()) {
					return;
				}
				try {
					if (cache == current) {
						Snapshot snapshot = get();
						content.showEngines(snapshot.engines(), current.root(), snapshot.cacheBytes());
						content.cacheSize.setToolTipText(snapshot.cacheError());
						if (snapshot.cacheError() != null) {
							content.cacheSize.setText("Size unavailable");
						}
						content.clearRefreshError();
						stopAction.refreshed();
						content.setStopPending(stopAction.blocksRequest());
					}
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				catch (ExecutionException e) {
					content.refreshError("Could not read engine status (" + errorType(e.getCause()) + ").");
				}
				if (refreshPending) {
					poll();
				}
			}
		};
		poll.execute();
	}

	private void saveSettings() {
		EngineSettings updated;
		try {
			updated = content.settings();
		}
		catch (IllegalArgumentException e) {
			Msg.showWarn(this, this, "Built-in Engine Settings", e.getMessage());
			return;
		}
		runWork(() -> {
			updated.save();
			return new EngineCache(updated.cacheFolder());
		}, saved -> {
			if (!saved.equals(cache)) {
				content.resetCache(saved.root());
			}
			cache = saved;
			content.setOperationFeedback("Settings saved.");
			refresh();
		}, e -> Msg.showError(this, this, "Built-in Engine",
			settingsError("Could not save built-in engine settings", e)));
	}

	private void openLog() {
		Path log = content.selectedLog();
		if (log == null) {
			return;
		}
		runWork(() -> {
			if (!Files.isRegularFile(log, java.nio.file.LinkOption.NOFOLLOW_LINKS) ||
					!Desktop.isDesktopSupported() || !Desktop.getDesktop().isSupported(Desktop.Action.OPEN)) {
				throw new IOException("Engine log unavailable");
			}
			Desktop.getDesktop().open(log.toFile());
			return null;
		}, ignored -> {}, e -> showError("Could not open engine log", e));
	}

	private void confirmStop() {
		var target = content.selectedStopTarget();
		if (target == null || stopAction.blocksRequest() || confirmingStop) {
			return;
		}
		var selection = new EngineStopAction.Selection(cache, target);
		DatabaseSources sources = databases.get();
		runWork(() -> findStopDatabases(target, sources), matches -> {
			confirmingStop = true;
			timer.stop();
			try {
				selection.confirm(() -> showStopPrompt(this, stopWarning(target, matches)),
					this::isDisplayable, this::requestStop);
			}
			finally {
				confirmingStop = false;
				if (isDisplayable()) {
					timer.start();
				}
			}
		}, e -> {
			showError("Could not check the databases for this engine", e);
			refresh();
		});
	}

	static int showStopPrompt(Component parent, String warning) {
		var details = new JTextArea(warning, 9, 48);
		details.setEditable(false);
		details.setLineWrap(true);
		details.setWrapStyleWord(true);
		details.setCaretPosition(0);
		return EngineConfirmation.show(parent, new JScrollPane(details), "Stop Built-in Engine", "Stop");
	}

	private void requestStop(EngineStopAction.Selection selection) {
		runWork(() -> EngineStop.request(selection.cache(), selection.target()), result -> {
			stopAction.submitted(selection, result);
			if (result == EngineStop.Result.REQUESTED) {
				content.setStopPending(true);
				content.setStopFeedback("Stop requested.");
				refresh();
			}
		}, e -> stopAction.failed());
	}

	private void finishStop(EngineStopAction.Outcome outcome) {
		if (!isDisplayable()) {
			return;
		}
		content.setStopFeedback(switch (outcome) {
			case CONFIRMED -> "Engine stopped.";
			case UNCONFIRMED -> "Engine shutdown could not be confirmed.";
			case STALE -> "The selected engine stopped or changed. Select a live engine and retry.";
			case FAILED -> "Could not request engine stop. Refreshing engine status.";
		});
		content.setStopPending(true);
		cancelPoll();
		refresh();
	}

	private static EngineStopDatabases.Matches findStopDatabases(EngineStop.Target target,
			DatabaseSources sources) {
		var directories = new ArrayList<Path>();
		boolean incomplete = false;
		for (String directory : sources.directories()) {
			try {
				Path path = Path.of(directory);
				if (path.isAbsolute()) {
					directories.add(path);
				}
				else {
					incomplete = true;
				}
			}
			catch (InvalidPathException e) {
				incomplete = true;
			}
		}
		var matches = EngineStopDatabases.find(target, directories, sources.projectSpec());
		return incomplete ? new EngineStopDatabases.Matches(matches.directories(), true) : matches;
	}

	static String stopWarning(EngineStop.Target target, EngineStopDatabases.Matches matches) {
		var text = new StringBuilder("Selected engine: ").append(target.configKey())
			.append("\n\nStopping this engine can interrupt embedding work in any session. ")
			.append("A later embedding operation may start it again.\n\n");
		if (matches.directories().isEmpty()) {
			text.append("No known matching databases.\n");
		}
		else {
			text.append("Known databases configured for this model and context:\n");
			for (Path directory : matches.directories()) {
				text.append(directory).append('\n');
			}
		}
		if (matches.incomplete()) {
			text.append("\nSome known database configurations could not be read.\n");
		}
		return text.append("\nOther tools, projects, or headless sessions may also use this engine.")
			.toString();
	}

	private record Cleanup(EngineManifest current, List<Path> paths) {}

	private void confirmDelete() {
		EngineCache current = cache;
		runWork(() -> {
			EngineManifest manifest = EngineManifest.shipped();
			return new Cleanup(manifest, CacheCleaner.unused(current, manifest));
		}, cleanup -> {
			if (cleanup.paths().isEmpty()) {
				content.setOperationFeedback("No unused engine files.");
				return;
			}
			String paths = String.join("\n", cleanup.paths().stream()
				.map(path -> current.root().relativize(path).toString()).toList());
			int choice;
			timer.stop();
			try {
				choice = showDeletePrompt(this, paths);
			}
			finally {
				if (isDisplayable()) {
					timer.start();
				}
			}
			if (choice == JOptionPane.OK_OPTION && isDisplayable()) {
				runWork(() -> CacheCleaner.deleteUnused(current, cleanup.current(), cleanup.paths()),
					bytes -> {
						content.setOperationFeedback("Cache space freed: " + formatBytes(bytes) + ".");
						refresh();
					}, e -> {
						showError("Could not delete all unused engine files", e);
						refresh();
					});
			}
		}, e -> showError("Could not list unused engine files", e));
	}

	static int showDeletePrompt(Component parent, String pathsText) {
		var paths = new JTextArea(pathsText, 8, 48);
		paths.setEditable(false);
		paths.setCaretPosition(0);
		var prompt = new JPanel(new BorderLayout(0, 6));
		prompt.add(new JLabel("Delete these unused cached artifacts?"), BorderLayout.NORTH);
		prompt.add(new JScrollPane(paths), BorderLayout.CENTER);
		return EngineConfirmation.show(parent, prompt, "Delete Unused Engine Files", "Delete");
	}

	private void cancelPoll() {
		if (poll != null) {
			var obsolete = poll;
			poll = null;
			refreshPending = true;
			obsolete.cancel(true);
		}
	}

	private <T> void runWork(Callable<T> action, Consumer<T> result, Consumer<Throwable> failure) {
		if (worker != null) {
			content.setOperationFeedback("An engine operation is already in progress.");
			return;
		}
		cancelPoll();
		content.setBusy(true);
		content.setOperationFeedback("Working...");
		var job = new SwingWorker<T, Void>() {
			@Override
			protected T doInBackground() throws Exception {
				return action.call();
			}

			@Override
			protected void done() {
				worker = null;
				if (!isDisplayable()) {
					return;
				}
				content.setBusy(false);
				content.setOperationFeedback(" ");
				try {
					result.accept(get());
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				catch (ExecutionException e) {
					failure.accept(e.getCause());
				}
				if (refreshPending) {
					poll();
				}
			}
		};
		worker = job;
		job.execute();
	}

	private void showError(String message, Throwable error) {
		Msg.showError(this, this, "Built-in Engine", errorMessage(message, error));
	}

	private static String errorMessage(String message, Throwable error) {
		return error instanceof CacheCleaner.LinkedCachePathException ? error.getMessage()
			: message + " (" + errorType(error) + ").";
	}

	private static String settingsError(String message, Throwable error) {
		return error instanceof IOException && error.getMessage() != null
			? error.getMessage() : errorMessage(message, error);
	}

	private static String errorType(Throwable error) {
		return error.getClass().getSimpleName();
	}

	static Dimension minimumContentSize() {
		return new Dimension(900, 540);
	}

	static Dimension preferredContentSize() {
		return new Dimension(1040, 590);
	}

	private static String formatBytes(long bytes) {
		if (bytes < 1024) {
			return bytes + " B";
		}
		if (bytes < 1024L * 1024) {
			return String.format(Locale.ROOT, "%.1f KiB", bytes / 1024.0);
		}
		if (bytes < 1024L * 1024 * 1024) {
			return String.format(Locale.ROOT, "%.1f MiB", bytes / (1024.0 * 1024));
		}
		return String.format(Locale.ROOT, "%.2f GiB", bytes / (1024.0 * 1024 * 1024));
	}

	static final class Content extends JPanel {
		static final String IDLE_TIMEOUT_HELP =
			"New engines use the idle timeout their Ghidra session reads at startup. " +
			"Running engines keep their current timeout.";
		private static final String AUTOMATIC = "Automatic (" + EngineDefaults.CPU_MODEL_QUANT +
			" on CPU, " + EngineDefaults.DEFAULT_MODEL_QUANT + " on GPU)";
		private final JTextField cachePath = new JTextField();
		private final JLabel cacheSize = new JLabel();
		private final JLabel status = new JLabel("Reading engine status...");
		private final JLabel operationFeedback = new JLabel(" ");
		private final JLabel stopFeedback = new JLabel();
		private final EngineTable engineTable = new EngineTable();
		private final JTable engines = new JTable(engineTable) {
			@Override
			public String getToolTipText(MouseEvent event) {
				int row = rowAtPoint(event.getPoint());
				int column = columnAtPoint(event.getPoint());
				return row < 0 || column < 0 ? null : getValueAt(row, column).toString();
			}
		};
		private final JButton refresh = new JButton("Refresh");
		private final JButton openLog = new JButton("Open log");
		private final JButton stop = new JButton("Stop...");
		private final JButton delete = new JButton("Delete unused files...");
		private final JButton save = new JButton("Save Settings");
		private final JButton close = new JButton("Close");
		private final JComboBox<String> quant = new JComboBox<>(
			new String[] { AUTOMATIC, EngineDefaults.DEFAULT_MODEL_QUANT, EngineDefaults.CPU_MODEL_QUANT });
		private final JCheckBox forceCpu = new JCheckBox("Force CPU");
		private final JSpinner idle;
		private final JTextArea idleNote = new JTextArea(IDLE_TIMEOUT_HELP);
		private final JPanel settingsForm;
		private final JPanel bottom = new JPanel(new BorderLayout(0, 5));
		private final JTextField localFolder = new JTextField(24);
		private final JTextField baseUrl = new JTextField(24) {
			@Override
			public String getToolTipText(MouseEvent event) {
				String url = getText();
				return url.isBlank() ? null : url;
			}
		};
		private final JTextField cacheFolder = new JTextField(24);
		private final JComboBox<Integer> context = new JComboBox<>(
			EngineDefaults.CONTEXT_CHOICES.stream().sorted().toArray(Integer[]::new));
		private boolean busy;
		private boolean stopPending;
		private String refreshError;
		private boolean loading = true;

		Content(EngineSettings settings, Path effectiveCache) {
			super(new BorderLayout(8, 8));
			setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
			setPreferredSize(preferredContentSize());
			quant.setSelectedItem(settings.modelQuant() == null ? AUTOMATIC : settings.modelQuant());
			forceCpu.setSelected(settings.forceCpu());
			idle = new JSpinner(new SpinnerNumberModel(settings.idleMinutes(), 1, 1440, 1));
			localFolder.setText(Objects.toString(settings.localFolder(), ""));
			baseUrl.setText(settings.baseUrl());
			ToolTipManager.sharedInstance().registerComponent(baseUrl);
			// The accessor returns the effective location. Preserve the distinction between an
			// explicit override and the platform default in the editable field.
			cacheFolder.setText(Objects.toString(settings.cacheFolderOverride(), ""));
			context.setSelectedItem(settings.contextTokens());

			add(statusPanel(), BorderLayout.CENTER);
			settingsForm = settingsPanel();
			bottom.add(settingsForm, BorderLayout.CENTER);
			var footer = new JPanel(new BorderLayout(8, 0));
			stopFeedback.setVisible(false);
			footer.add(stopFeedback, BorderLayout.NORTH);
			footer.add(operationFeedback, BorderLayout.CENTER);
			footer.add(buttons(save, close), BorderLayout.EAST);
			bottom.add(footer, BorderLayout.SOUTH);
			add(bottom, BorderLayout.SOUTH);

			cachePath.setText(effectiveCache.toString());
			cacheSize.setText("Calculating size...");
			engines.getSelectionModel().addListSelectionListener(e -> syncActions());
			syncActions();
		}

		@Override
		public void doLayout() {
			super.doLayout();
			// Let the settings grid assign the note's width before measuring its wrapped height.
			bottom.doLayout();
			settingsForm.doLayout();
			idleNote.getParent().doLayout();
			if (idleNote.getWidth() > 0) {
				int height = ConfigureDatabaseLayout.textHeight(idleNote, idleNote.getWidth());
				if (height != idleNote.getPreferredSize().height) {
					idleNote.setPreferredSize(new Dimension(1, height));
					super.doLayout();
				}
			}
		}

		private JPanel statusPanel() {
			engines.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
			engines.setFillsViewportHeight(true);
			engines.setAutoResizeMode(JTable.AUTO_RESIZE_ALL_COLUMNS);
			int[] widths = { 90, 125, 255, 90, 295, 160 };
			for (int i = 0; i < widths.length; i++) {
				engines.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
			}
			engines.getColumnModel().getColumn(2).setMinWidth(widths[2]);
			engines.getColumnModel().getColumn(4).setMinWidth(widths[4]);
			var memory = engines.getColumnModel().getColumn(3);
			var header = engines.getTableHeader().getDefaultRenderer().getTableCellRendererComponent(
				engines, memory.getHeaderValue(), false, false, -1, 3);
			memory.setMinWidth(Math.max(80, header.getPreferredSize().width));

			var panel = new JPanel(new BorderLayout(6, 4));
			panel.add(status, BorderLayout.NORTH);
			panel.add(new JScrollPane(engines), BorderLayout.CENTER);

			var cache = new JPanel(new BorderLayout(6, 0));
			cachePath.setEditable(false);
			JLabel label = new JLabel("Cache");
			label.setLabelFor(cachePath);
			cache.add(label, BorderLayout.WEST);
			cache.add(cachePath, BorderLayout.CENTER);
			cache.add(cacheSize, BorderLayout.EAST);
			var actions = new JPanel(new BorderLayout(0, 4));
			actions.add(cache, BorderLayout.NORTH);
			actions.add(buttons(refresh, openLog, stop, delete), BorderLayout.SOUTH);
			panel.add(actions, BorderLayout.SOUTH);
			return panel;
		}

		private JPanel settingsPanel() {
			var form = new JPanel(new GridBagLayout());
			form.setBorder(BorderFactory.createTitledBorder("Settings for future starts"));
			addField(form, 0, "Model file", quant);
			addField(form, 1, "Accelerator", forceCpu);
			var editor = ((JSpinner.DefaultEditor) idle.getEditor()).getTextField();
			editor.getAccessibleContext().setAccessibleDescription(IDLE_TIMEOUT_HELP);
			addField(form, 2, "Idle minutes", idleSettings(), editor);
			addField(form, 3, "Local folder", localFolder);
			addField(form, 4, "Base URL", baseUrl);
			addField(form, 5, "Cache folder override", cacheFolder);
			addField(form, 6, "Context (tokens)", context);
			var note = new JTextArea("To change the input cap of an existing database, " +
				"use Rebuild vectors under the new cap.", 2, 1);
			note.setEditable(false);
			note.setFocusable(false);
			note.setOpaque(false);
			note.setLineWrap(true);
			note.setWrapStyleWord(true);
			GridBagConstraints constraints = new GridBagConstraints();
			constraints.gridy = 7;
			constraints.gridwidth = 2;
			constraints.fill = GridBagConstraints.HORIZONTAL;
			constraints.insets = new Insets(6, 4, 2, 4);
			form.add(note, constraints);
			return form;
		}

		private static void addField(JPanel panel, int row, String text, JComponent field) {
			addField(panel, row, text, field, field);
		}

		private JPanel idleSettings() {
			idleNote.setFont(UIManager.getFont("Label.font"));
			idleNote.setEditable(false);
			idleNote.setFocusable(false);
			idleNote.setOpaque(false);
			idleNote.setLineWrap(true);
			idleNote.setWrapStyleWord(true);
			idleNote.setPreferredSize(new Dimension(1, 1));

			var field = new JPanel(new GridBagLayout());
			var constraints = new GridBagConstraints();
			constraints.gridy = 0;
			field.add(idle, constraints);
			constraints.insets = new Insets(0, 8, 0, 0);
			constraints.fill = GridBagConstraints.HORIZONTAL;
			constraints.weightx = 1;
			field.add(idleNote, constraints);
			return field;
		}

		private static void addField(JPanel panel, int row, String text, JComponent field, JComponent labelTarget) {
			JLabel label = new JLabel(text);
			label.setLabelFor(labelTarget);
			GridBagConstraints constraints = new GridBagConstraints();
			constraints.gridx = 0;
			constraints.gridy = row;
			constraints.anchor = GridBagConstraints.LINE_START;
			constraints.insets = new Insets(2, 4, 2, 6);
			panel.add(label, constraints);
			constraints.gridx = 1;
			constraints.weightx = 1;
			constraints.fill = field instanceof JCheckBox
				? GridBagConstraints.NONE : GridBagConstraints.HORIZONTAL;
			panel.add(field, constraints);
		}

		EngineSettings settings() {
			try {
				idle.commitEdit();
			}
			catch (ParseException e) {
				throw new IllegalArgumentException("Enter idle minutes between 1 and 1440.");
			}
			String model = quant.getSelectedIndex() == 0 ? null : (String) quant.getSelectedItem();
			return new EngineSettings(baseUrl.getText(), folder(localFolder, "Local folder"),
				folder(cacheFolder, "Cache folder"), model, forceCpu.isSelected(),
				(Integer) idle.getValue(), (Integer) context.getSelectedItem());
		}

		private static Path folder(JTextField input, String label) {
			String value = input.getText();
			try {
				return value.isBlank() ? null : Path.of(value);
			}
			catch (InvalidPathException e) {
				throw new IllegalArgumentException(label + " is not a valid path.");
			}
		}

		void showEngines(List<EngineStatus.Display> rows, Path path, long bytes) {
			if (!engineTable.rows.equals(rows)) {
				int selected = engines.getSelectedRow();
				String key = selected < 0 ? null : engineTable.rows.get(selected).status().configKey();
				engineTable.rows = List.copyOf(rows);
				engineTable.fireTableDataChanged();
				for (int i = 0; i < rows.size(); i++) {
					if (key == null || key.equals(rows.get(i).status().configKey())) {
						engines.setRowSelectionInterval(i, i);
						break;
					}
				}
			}
			if (!cachePath.getText().equals(path.toString())) {
				cachePath.setText(path.toString());
				cachePath.setCaretPosition(0);
			}
			cacheSize.setText(formatBytes(bytes));
			loading = false;
			syncActions();
		}

		void resetCache(Path path) {
			showEngines(List.of(), path, 0);
			cacheSize.setText("Calculating size...");
			loading = true;
			syncActions();
		}

		Path selectedLog() {
			var row = selectedEngine();
			return row == null ? null : row.status().logFile();
		}

		EngineStop.Target selectedStopTarget() {
			var row = selectedEngine();
			return row == null ? null : row.stopTarget();
		}

		private EngineStatus.Display selectedEngine() {
			int selected = engines.getSelectedRow();
			return selected < 0 || selected >= engineTable.rows.size()
					? null : engineTable.rows.get(selected);
		}

		void setBusy(boolean busy) {
			this.busy = busy;
			syncActions();
		}

		void setOperationFeedback(String message) {
			operationFeedback.setText(message);
		}

		void setStopFeedback(String message) {
			stopFeedback.setText(message);
			stopFeedback.setVisible(true);
		}

		void setStopPending(boolean stopPending) {
			this.stopPending = stopPending;
			syncActions();
		}

		void refreshError(String error) {
			refreshError = error;
			syncActions();
		}

		void clearRefreshError() {
			refreshError(null);
		}

		private void syncActions() {
			openLog.setEnabled(!busy && selectedLog() != null);
			var row = selectedEngine();
			stop.setEnabled(!busy && !stopPending && refreshError == null && selectedStopTarget() != null);
			String guidance = row == null ? null : switch (row.stopUnavailable()) {
				case OLDER_LAUNCHER -> "Stop is available after this launcher exits and a new engine starts.";
				case UNSUPPORTED_FILESYSTEM -> "Stop requires a filesystem with secure directory operations.";
				case UNVERIFIED_RUN_PATH -> "Choose a physical cache folder without links to use Stop.";
				case null -> null;
			};
			stop.setToolTipText(guidance);
			stop.getAccessibleContext().setAccessibleDescription(guidance);
			refresh.setEnabled(!busy);
			delete.setEnabled(!busy);
			save.setEnabled(!busy);
			if (refreshError != null) {
				status.setText(refreshError);
			}
			else if (loading) {
				status.setText("Reading engine status...");
			}
			else {
				status.setText(engineTable.rows.isEmpty() ? "No engine activity to display." : "Engine status");
			}
		}

		private static JPanel buttons(JButton... buttons) {
			var panel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
			for (JButton button : buttons) {
				panel.add(button);
			}
			return panel;
		}
	}

	private static final class EngineTable extends AbstractTableModel {
		private static final String[] COLUMNS = {
			"State", "Device", "Model file", "Memory", "Configuration", "Warning"
		};
		private List<EngineStatus.Display> rows = List.of();

		@Override
		public int getRowCount() {
			return rows.size();
		}

		@Override
		public int getColumnCount() {
			return COLUMNS.length;
		}

		@Override
		public String getColumnName(int column) {
			return COLUMNS[column];
		}

		@Override
		public Object getValueAt(int row, int column) {
			EngineStatus status = rows.get(row).status();
			return switch (column) {
				case 0 -> switch (status.state()) {
					case STOPPED -> "Stopped";
					case DOWNLOADING -> "Downloading";
					case UNPACKING -> "Unpacking";
					case STARTING -> "Starting";
					case RUNNING -> "Running";
					case UNHEALTHY -> "Unhealthy";
					case STOPPING -> "Stopping";
					case UNKNOWN -> "Unknown";
				};
				case 1 -> device(status.device());
				case 2 -> Objects.toString(status.modelFile(), "");
				case 3 -> status.rssBytes() > 0 ? formatBytes(status.rssBytes()) : "";
				case 4 -> status.configKey();
				default -> rows.get(row).warning();
			};
		}

		private static String device(String label) {
			if (label == null) {
				return "";
			}
			return label.startsWith("MTL") || label.startsWith("CUDA") || label.equals("METAL")
				? "GPU (" + label + ")" : label;
		}
	}
}
