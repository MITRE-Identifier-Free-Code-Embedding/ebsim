package ghidra.features.bsim.embedding;

import static ghidra.features.bsim.embedding.SetupWizardSession.Step.*;

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Component;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Rectangle;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.ToIntFunction;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import docking.DialogComponentProvider;
import docking.DockingWindowManager;
import ghidra.features.bsim.embedding.SetupWizardSession.PendingDatabase;
import ghidra.features.bsim.embedding.SetupWizardSession.Route;
import ghidra.features.bsim.embedding.SetupWizardSession.Step;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.ui.ApiKeyStore;
import ghidra.features.bsim.embedding.ui.CheckOutcomeGate;
import ghidra.features.bsim.embedding.ui.ConfigureDatabaseLayout;
import ghidra.features.bsim.embedding.ui.IdentityText;
import ghidra.features.bsim.embedding.ui.ServerCheckStatus;
import ghidra.features.bsim.embedding.ui.ServerCheckStatus.Retry;
import ghidra.features.bsim.embedding.ui.ServerConnectionPanel;
import ghidra.framework.Application;
import ghidra.framework.OperatingSystem;
import ghidra.util.Msg;
import ghidra.util.task.TaskLauncher;
import ghidra.util.task.TaskMonitorAdapter;

/** The modal setup guide. Only Finish hands a prepared database to the persistence worker. */
final class SetupWizardDialog extends DialogComponentProvider {
	enum Exit { CLOSED, OPTED_OUT, FINISHED }

	@FunctionalInterface
	interface FinishHandler {
		/** Publishes the saved configuration on the EDT and returns a display-safe outcome. */
		String finish(Component parent, EmbeddingDatabaseConfig config, boolean projectDefault,
				boolean ingest);
	}

	private final SetupWizardSession session = new SetupWizardSession();
	private final FinishHandler finish;
	private final BiFunction<Component, Path, StartBuiltinEngineTask> builtinFactory;
	private final BiConsumer<Component, StartBuiltinEngineTask> builtinLauncher;
	private final Path moduleRoot;
	private final URI releasePage;
	private final Consumer<URI> browse;
	private final Map<Route, JRadioButton> choices = new EnumMap<>(Route.class);
	private final CardLayout layout = new CardLayout();
	private final JPanel cards = new JPanel(layout);
	private final JLabel heading = new JLabel();
	private final JPanel remoteContent = new JPanel(ConfigureDatabaseLayout.wrappingBorderLayout());
	private final JPanel remoteForm = new JPanel(ConfigureDatabaseLayout.wrappingBorderLayout());
	private final JTextField server = named(new JTextField(34), "server");
	private final ServerConnectionPanel connection;
	private final JTextArea directions = text(3, "directions");
	private final JTextArea serveCommand = text(3, "serveCommand");
	private final JButton copyCommand = named(new JButton("Copy"), "copyCommand");
	private final JPanel serveControls = new JPanel(ConfigureDatabaseLayout.wrappingBorderLayout());
	private final JTextField engineFolder = named(new JTextField(34), "engineFolder");
	private final JButton browseEngineFolder = named(new JButton("Browse..."), "browseEngineFolder");
	private final JPanel engineFolderControls = new JPanel(new BorderLayout(8, 0));
	private final JPanel checkControls = new JPanel(new BorderLayout());
	private final JTextArea checkStatus = text(4, "checkStatus");
	private final JTextArea databaseStatus = text(3, "databaseStatus");
	private final JTextArea summary = text(8, "summary");
	private final JComboBox<String> directory;
	private final JCheckBox project = named(new JCheckBox("Set as the project default"), "project");
	private final JCheckBox ingest = named(new JCheckBox("Ingest the open program"), "ingest");
	private final JButton recipes = named(new JButton("Open deployment recipes"), "recipes");
	private final JButton test = named(new JButton("Test server"), "test");
	private final JButton back = named(new JButton("Back"), "back");
	private final JButton next = named(new JButton("Next"), "next");
	private final JButton optOut = named(new JButton("Don't show again"), "optOut");
	private final boolean automatic;
	private final boolean ingestAvailable;

	private Route route = Route.BUILTIN;
	private Runnable onShown = () -> {};
	private Exit exit = Exit.CLOSED;
	private boolean closed;
	private boolean saving;
	private boolean finishCallbackFailed;
	private boolean savedWithAddRestriction;
	private CheckOutcomeGate gate;
	private SwingWorker<?, ?> checkWorker;
	private StartBuiltinEngineTask builtinTask;
	// Completions stage an advance; only Next advances the session to Database.
	private Runnable acceptCheck;
	private SwingWorker<PendingDatabase, Void> preparationWorker;
	private TaskMonitorAdapter preparationMonitor;
	private PendingDatabase preview;
	private boolean showDatabaseWarning;

	static Exit show(Component parent, ApiKeyStore keys, URI releasePage,
			List<String> recentDirectories, boolean projectDefaultAvailable, boolean ingestAvailable,
			boolean automatic, Runnable onShown, FinishHandler finish) {
		var module = Application.getModuleRootDir("BSimEmbedding");
		var root = module == null ? null : module.getFile(false);
		var dialog = new SetupWizardDialog(keys, releasePage, root == null ? null : root.toPath(),
			recentDirectories, projectDefaultAvailable, ingestAvailable, automatic, finish,
			SetupWizardDialog::browseDesktop, StartBuiltinEngineTask::forSetupGuide,
			(component, task) -> new TaskLauncher(task, component, 0));
		dialog.onShown = onShown;
		DockingWindowManager.showDialog(parent, dialog);
		return dialog.exit();
	}

	@Override
	protected void dialogShown() {
		super.dialogShown();
		onShown.run();
	}

	SetupWizardDialog(ApiKeyStore keys, URI releasePage, Path moduleRoot, List<String> recentDirectories,
			boolean projectDefaultAvailable, boolean ingestAvailable, boolean automatic,
			FinishHandler finish, Consumer<URI> browse,
			BiFunction<Component, Path, StartBuiltinEngineTask> builtinFactory,
			BiConsumer<Component, StartBuiltinEngineTask> builtinLauncher) {
		super("Set Up Embedding BSim", true);
		this.finish = finish;
		this.builtinFactory = builtinFactory;
		this.builtinLauncher = builtinLauncher;
		this.moduleRoot = moduleRoot;
		this.releasePage = releasePage;
		this.browse = browse;
		this.automatic = automatic;
		this.ingestAvailable = ingestAvailable;

		connection = named(new ServerConnectionPanel(keys, this::address, false), "connection");
		directory = named(new JComboBox<>(recentDirectories.toArray(String[]::new)), "directory");
		directory.setEditable(true);
		directory.setPrototypeDisplayValue("/path/to/embedding-bsim/database/directory");
		project.setVisible(projectDefaultAvailable);
		project.setEnabled(projectDefaultAvailable);
		cards.add(whereCard(), WHERE.name());
		cards.add(connectionCard(), CONNECT.name());
		cards.add(databaseCard(), DATABASE.name());
		var review = new JPanel(new BorderLayout());
		review.add(new JScrollPane(summary), BorderLayout.CENTER);
		review.add(ingest, BorderLayout.SOUTH);
		cards.add(review, DONE.name());
		// Keep the opening size as the cards change. Variable content scrolls within its card.
		cards.setPreferredSize(cards.getPreferredSize());
		var work = new JPanel(new BorderLayout(0, 10));
		work.setBorder(BorderFactory.createEmptyBorder(12, 12, 6, 12));
		work.add(heading, BorderLayout.NORTH);
		work.add(cards, BorderLayout.CENTER);
		addWorkPanel(work);
		addButton(optOut);
		addButton(back);
		addButton(next);
		addCancelButton();
		setRememberSize(false);
		setRememberLocation(false);
		optOut.addActionListener(event -> {
			if (automatic && step() == WHERE && !closed) {
				exit = Exit.OPTED_OUT;
				close();
			}
		});
		back.addActionListener(event -> goBack());
		next.addActionListener(event -> goNext());
		test.addActionListener(event -> check());
		connection.addDraftEditListener(this::connectionEdited);
		watchText(engineFolder, this::connectionEdited);
		watchText(server, () -> {
			connectionEdited();
			connection.addressEdited();
		});
		server.addFocusListener(new FocusAdapter() {
			@Override
			public void focusLost(FocusEvent event) {
				connection.syncKeyRows();
			}
		});
		watchText((JTextField) directory.getEditor().getEditorComponent(), () -> {
			cancelPreparation();
			preview = null;
			showDatabaseWarning = false;
			ingest.setSelected(false);
			databaseStatus.setText("");
			refresh();
		});
		refresh();
	}

	Step step() {
		return preview == null || showDatabaseWarning ? session.step() : DONE;
	}

	Exit exit() {
		return exit;
	}

	private JPanel whereCard() {
		var panel = stack();
		var group = new ButtonGroup();
		addRoute(panel, group, Route.BUILTIN,
			"On this computer, managed by Ghidra (recommended)");
		addRoute(panel, group, Route.SELF_HOSTED,
			"On a server I start myself on this computer");
		addRoute(panel, group, Route.PROVIDED, "On a server someone gave me");
		addRoute(panel, group, Route.ORGANIZATION, "In my organization's existing deployment");
		choices.get(Route.BUILTIN).setSelected(true);
		return panel;
	}

	private void addRoute(JPanel panel, ButtonGroup group, Route value, String label) {
		var button = named(new JRadioButton(label), value.name());
		button.addActionListener(event -> route = value);
		choices.put(value, button);
		group.add(button);
		panel.add(button);
	}

	private JPanel connectionCard() {
		var serverInput = new JPanel(new BorderLayout());
		var label = new JLabel("Server URL:");
		label.setLabelFor(server);
		serverInput.add(label, BorderLayout.NORTH);
		serverInput.add(server, BorderLayout.CENTER);
		remoteForm.add(serverInput, BorderLayout.NORTH);
		remoteForm.add(connection, BorderLayout.CENTER);

		remoteContent.add(buttonRow(recipes), BorderLayout.NORTH);
		remoteContent.add(remoteForm, BorderLayout.CENTER);

		serveCommand.setText(SetupWizardResources.serveCommand(moduleRoot, System.getProperty("java.home"),
			OperatingSystem.CURRENT_OPERATING_SYSTEM == OperatingSystem.WINDOWS));
		serveCommand.setCaretPosition(0);
		serveControls.add(serveCommand, BorderLayout.NORTH);
		serveControls.add(buttonRow(copyCommand), BorderLayout.CENTER);
		serveControls.setVisible(false);
		copyCommand.addActionListener(event -> copyServeCommand());

		var engineLabel = new JLabel("Local engine files folder (optional):");
		engineLabel.setLabelFor(engineFolder);
		engineFolderControls.add(engineLabel, BorderLayout.NORTH);
		engineFolderControls.add(engineFolder, BorderLayout.CENTER);
		engineFolderControls.add(browseEngineFolder, BorderLayout.EAST);
		engineFolderControls.setVisible(false);
		browseEngineFolder.addActionListener(event -> {
			var chooser = directoryChooser(engineFolder.getText(), "Select Local Engine Files Folder");
			if (chooser.showOpenDialog(cards) == JFileChooser.APPROVE_OPTION) {
				engineFolder.setText(chooser.getSelectedFile().getAbsolutePath());
			}
		});

		var routeControls = new JPanel(ConfigureDatabaseLayout.wrappingBorderLayout());
		routeControls.add(serveControls, BorderLayout.NORTH);
		routeControls.add(engineFolderControls, BorderLayout.CENTER);
		routeControls.add(remoteContent, BorderLayout.SOUTH);
		var content = new JPanel(ConfigureDatabaseLayout.wrappingBorderLayout());
		content.add(directions, BorderLayout.NORTH);
		content.add(routeControls, BorderLayout.CENTER);
		var formScroll = new JScrollPane(new ConnectionViewport(content));
		formScroll.setBorder(BorderFactory.createEmptyBorder());

		var panel = new JPanel(new BorderLayout());
		panel.add(formScroll, BorderLayout.CENTER);
		checkControls.add(buttonRow(test), BorderLayout.NORTH);
		checkControls.add(new JScrollPane(checkStatus), BorderLayout.CENTER);
		panel.add(checkControls, BorderLayout.SOUTH);
		recipes.addActionListener(event -> openRecipes());
		return panel;
	}

	/** Measures the entire form at the viewport width so even long notes can scroll. */
	private static final class ConnectionViewport extends JPanel implements Scrollable {
		ConnectionViewport(JPanel content) {
			super(ConfigureDatabaseLayout.wrappingBorderLayout());
			add(content, BorderLayout.NORTH);
		}

		@Override
		public Dimension getPreferredSize() {
			Dimension size = super.getPreferredSize();
			if (getParent() instanceof JViewport viewport && viewport.getWidth() > 0) {
				size.height = ConfigureDatabaseLayout.requiredContentHeight(this, viewport.getWidth());
			}
			return size;
		}

		@Override
		public Dimension getPreferredScrollableViewportSize() {
			return getPreferredSize();
		}

		@Override
		public int getScrollableUnitIncrement(Rectangle bounds, int orientation, int direction) {
			return getFontMetrics(getFont()).getHeight();
		}

		@Override
		public int getScrollableBlockIncrement(Rectangle bounds, int orientation, int direction) {
			return bounds.height;
		}

		@Override
		public boolean getScrollableTracksViewportWidth() {
			return true;
		}

		@Override
		public boolean getScrollableTracksViewportHeight() {
			return getParent() instanceof JViewport viewport &&
				getPreferredSize().height <= viewport.getHeight();
		}
	}

	private JPanel databaseCard() {
		var panel = stack();
		var browseFolder = new JButton("Browse...");
		browseFolder.addActionListener(event -> chooseDatabaseFolder(chooser -> chooser.showSaveDialog(cards)));
		var folder = new JPanel(new BorderLayout(8, 0));
		folder.add(directory, BorderLayout.CENTER);
		folder.add(browseFolder, BorderLayout.EAST);
		var label = new JLabel("Database folder:");
		label.setLabelFor(directory);
		panel.add(label);
		folder.setAlignmentX(Component.LEFT_ALIGNMENT);
		folder.setMaximumSize(new Dimension(Integer.MAX_VALUE, folder.getPreferredSize().height));
		panel.add(folder);
		panel.add(project);
		var status = new JScrollPane(databaseStatus);
		status.setBorder(BorderFactory.createEmptyBorder());
		status.setAlignmentX(Component.LEFT_ALIGNMENT);
		panel.add(status);
		return panel;
	}

	void chooseDatabaseFolder(ToIntFunction<JFileChooser> show) {
		var chooser = directoryChooser(directoryText(), "Select Embedding BSim Database Directory");
		if (show.applyAsInt(chooser) == JFileChooser.APPROVE_OPTION) {
			String selected = chooser.getSelectedFile().getAbsolutePath();
			directory.setSelectedItem(selected);
			// Selecting the same history item can leave different text in the editable field.
			directory.getEditor().setItem(selected);
		}
	}

	private static JFileChooser directoryChooser(String current, String title) {
		var chooser = new JFileChooser();
		if (!current.isBlank()) {
			try {
				chooser.setSelectedFile(databasePath(current).toFile());
			}
			catch (InvalidPathException e) {
				// Allow the chooser to replace invalid typed paths.
			}
		}
		chooser.setDialogTitle(title);
		chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
		return chooser;
	}

	private void copyServeCommand() {
		try {
			Toolkit.getDefaultToolkit().getSystemClipboard()
				.setContents(new StringSelection(serveCommand.getText()), null);
		}
		catch (IllegalStateException e) {
			Msg.showWarn(this, cards, "Copy Command", "The clipboard is busy. Try Copy again.");
		}
	}

	private void refresh() {
		Step step = step();
		heading.setText(switch (step) {
			case WHERE -> "Where should the model run?";
			case CONNECT -> "Connect to the embedding model";
			case CHECK -> "Check the server and model";
			case DATABASE -> "Choose a database folder";
			case DONE -> {
				if (finishCallbackFailed) {
					yield "Database saved with a setup error";
				}
				if (savedWithAddRestriction) {
					yield "Database saved";
				}
				yield exit == Exit.FINISHED ? "Embedding BSim is ready" : "Review setup";
			}
		});
		layout.show(cards, (step == CHECK ? CONNECT : step).name());
		remoteContent.setVisible(route != Route.BUILTIN);
		serveControls.setVisible(route == Route.SELF_HOSTED && !serveCommand.getText().isEmpty());
		engineFolderControls.setVisible(route == Route.BUILTIN);
		engineFolder.setEnabled(gate == null);
		browseEngineFolder.setEnabled(gate == null);
		recipes.getParent().setVisible(route == Route.ORGANIZATION);
		checkControls.setVisible(step == CHECK);
		test.setText(route == Route.BUILTIN ? "Check built-in engine" : "Test server");
		test.setEnabled(gate == null);
		ingest.setVisible(ingestAvailable && step == DONE && preview != null &&
			preview.allowsIngest());
		ingest.setEnabled(ingest.isVisible() && !saving);
		back.setEnabled(step != WHERE && !saving && exit != Exit.FINISHED);
		setCancelEnabled(!saving);
		cancelButton.setText(exit == Exit.FINISHED ? "Close" : "Cancel");
		optOut.setVisible(automatic && step == WHERE);
		next.setText(step == DONE ? "Finish" : "Next");
		next.setVisible(exit != Exit.FINISHED);
		next.setEnabled(!saving && switch (step) {
			case CHECK -> gate == null && acceptCheck != null;
			case DATABASE -> preparationWorker == null;
			default -> true;
		});
		setDefaultButton(exit == Exit.FINISHED ? cancelButton : next);
	}

	private void goNext() {
		switch (step()) {
			case WHERE -> {
				session.advanceToConnect(route);
				directions.setText(switch (route) {
					case BUILTIN -> "Ghidra starts and checks the built-in engine when you choose " +
						"Check built-in engine. It asks before downloading missing files. " +
						"For offline setup, select the folder containing your engine files. " +
						"The check saves your selection. Leave it blank to keep the current setting.";
					case SELF_HOSTED -> serveCommand.getText().isEmpty()
						? "The installed wrapper path is unavailable. Enter the URL of your running server."
						: "Copy and run the command in a terminal (PowerShell on Windows). " +
							"Enter the printed server URL and use the key from the printed API key file.";
					case PROVIDED -> "Enter the server URL and any API key details you were given.";
					case ORGANIZATION -> "Open the recipes for connection details, then enter your " +
						"organization's server URL and any API key details.";
				});
				directions.setCaretPosition(0);
			}
			case CONNECT -> {
				session.beginCheck();
				checkStatus.setText("");
			}
			case CHECK -> {
				if (acceptCheck != null) {
					Runnable accept = acceptCheck;
					acceptCheck = null;
					accept.run();
				}
			}
			case DATABASE -> {
				if (showDatabaseWarning) {
					showReview();
				}
				else {
					prepareDatabase();
				}
			}
			case DONE -> saveDatabase();
		}
		refresh();
	}

	private void goBack() {
		if (saving || exit == Exit.FINISHED) {
			return;
		}
		stopCheck();
		cancelPreparation();
		if (preview != null && !showDatabaseWarning) {
			preview = null;
		}
		else {
			preview = null;
			showDatabaseWarning = false;
			session.back();
		}
		ingest.setSelected(false);
		checkStatus.setText("");
		databaseStatus.setText("");
		refresh();
	}

	private void check() {
		stopCheck();
		if (route == Route.BUILTIN) {
			checkBuiltin();
		}
		else {
			checkRemote();
		}
		refresh();
	}

	private void checkBuiltin() {
		Path localFolder;
		try {
			String folder = engineFolder.getText();
			localFolder = folder.isBlank() ? null : Path.of(folder);
			if (localFolder != null && !localFolder.isAbsolute()) {
				checkStatus.setText("Enter an absolute path for the local engine files folder.");
				return;
			}
		}
		catch (InvalidPathException e) {
			checkStatus.setText("Enter a valid path for the local engine files folder.");
			return;
		}
		long attempt = session.beginCheck();
		var current = new CheckOutcomeGate(() -> session.isCurrentCheck(attempt),
			() -> BuiltinAddress.PREFIX);
		gate = current;
		var task = builtinFactory.apply(cards, localFolder);
		builtinTask = task;
		refresh();
		try {
			var result = EmbeddingBSimPlugin.runBuiltinEngine(current, checkStatus, task,
				() -> builtinLauncher.accept(cards, task),
				message -> Msg.showError(this, cards, "Built-in Engine Check", message));
			if (result != null) {
				var verified = result.verified();
				var fingerprint = verified.fingerprint();
				String identity = ServerCheckStatus.identityLine(fingerprint);
				if (verified.manifest() != null && fingerprint.verdict() == Verdict.PUBLISHED) {
					checkStatus.append("\n" + identity);
					acceptCheck = () -> {
						if (!session.acceptBuiltin(attempt, result)) {
							checkStatus.setText("The built-in engine check is out of date. Check it again.");
						}
					};
				}
				else {
					// Keep the fingerprint reason and the launcher log, as Configure Database does.
					String detail = fingerprint.detail() == null || fingerprint.detail().isBlank() ? ""
						: "\n" + ModelServerEmbeddingProvider.redactDiagnostic(fingerprint.detail());
					Path log = verified.endpoint().runDir().resolve("launcher.log");
					String logLine = java.nio.file.Files.isRegularFile(log,
						java.nio.file.LinkOption.NOFOLLOW_LINKS) ? "\nLauncher log: " + log : "";
					checkStatus.setText(identity + detail +
						"\nSetup requires a match to the published model. Check the built-in engine again." +
						logLine);
				}
				checkStatus.setCaretPosition(0);
			}
		}
		finally {
			builtinTask = null;
			checkCompleted(current);
		}
	}

	private void checkRemote() {
		String address = address();
		if (address.isBlank()) {
			checkStatus.setText("Enter an embedding server URL.");
			return;
		}
		URI uri = DatabaseConnectionChecks.checkedServerUri(cards, address, connection);
		if (uri == null) {
			return;
		}
		var snapshot = connection.snapshot();
		if (DatabaseConnectionChecks.typedKeyNotUsed(cards, checkStatus, snapshot, uri)) {
			return;
		}
		var auth = snapshot.pendingSettings(uri);
		String model = connection.requestedModel();
		long attempt = session.beginCheck();
		var current = new CheckOutcomeGate(() -> session.isCurrentCheck(attempt), this::address);
		gate = current;
		checkWorker = DatabaseConnectionChecks.runRemote(cards, current, checkStatus, connection,
			List.of(), address, snapshot, () -> DatabaseConnectionChecks.identifyServer(address, model,
				ServerAuth.resolve(uri, System::getenv, auth)), checked -> {
					if (checked.manifest() != null && checked.fingerprint().verdict() != Verdict.CHECK_FAILED) {
						acceptCheck = () -> {
							if (!session.acceptRemote(attempt, checked, snapshot)) {
								checkStatus.setText(Retry.WIZARD.authChanged());
							}
						};
					}
					else {
						checkStatus.setText("Verify the model identity before continuing. " +
							"Select Test server to check again.\n" + checkStatus.getText());
						checkStatus.setCaretPosition(0);
					}
				}, false, Retry.WIZARD, () -> checkCompleted(current));
	}

	private void checkCompleted(CheckOutcomeGate completed) {
		if (completed == gate) {
			gate = null;
			checkWorker = null;
			refresh();
		}
	}

	private void connectionEdited() {
		if (session.step() == CHECK) {
			stopCheck();
			session.beginCheck();
			checkStatus.setText("");
			refresh();
		}
	}

	private void stopCheck() {
		acceptCheck = null;
		if (gate != null) {
			gate.cancel();
			gate = null;
		}
		if (checkWorker != null) {
			checkWorker.cancel(true);
			checkWorker = null;
		}
		if (builtinTask != null) {
			builtinTask.cancel();
		}
	}

	private void prepareDatabase() {
		String selected = directoryText();
		if (selected.isEmpty()) {
			databaseStatus.setText("Choose a database folder.");
			return;
		}
		Path path;
		try {
			path = databasePath(selected);
		}
		catch (InvalidPathException e) {
			databaseStatus.setText("Enter a valid database folder.");
			return;
		}
		var checked = session.preparation();
		var monitor = new TaskMonitorAdapter(true);
		preparationMonitor = monitor;
		databaseStatus.setText("Checking the database folder...");
		preparationWorker = new SwingWorker<PendingDatabase, Void>() {
			@Override
			protected PendingDatabase doInBackground() throws IOException {
				return checked.prepare(path, IdentityText.askOnSwing(cards, monitor));
			}

			@Override
			protected void done() {
				if (preparationWorker != this) {
					return;
				}
				preparationWorker = null;
				preparationMonitor = null;
				try {
					preview = get();
					if (preview.allowsIngest()) {
						showReview();
					}
					else {
						showDatabaseWarning = true;
						ingest.setSelected(false);
						databaseStatus.setText(identityMessage(preview) +
							"\nSelect Next to review this configuration.");
						databaseStatus.setCaretPosition(0);
					}
				}
				catch (CancellationException e) {
					databaseStatus.setText("");
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					databaseStatus.setText("Database preparation interrupted.");
				}
				catch (ExecutionException e) {
					databaseStatus.setText("Unable to prepare the database. " + detail(e.getCause()));
				}
				refresh();
			}
		};
		preparationWorker.execute();
	}

	private static Path databasePath(String selected) {
		Path path = Path.of(selected);
		return (path.isAbsolute() ? path : Path.of(System.getProperty("user.home")).resolve(path))
			.toAbsolutePath().normalize();
	}

	private void showReview() {
		showDatabaseWarning = false;
		summary.setText(describe(preview) + "\n\n" +
			(project.isSelected() ? "Set as the project default.\n" : "") +
			"Select Finish to save this configuration.");
		summary.setCaretPosition(0);
	}

	private void cancelPreparation() {
		if (preparationWorker != null) {
			var cancelled = preparationWorker;
			preparationWorker = null;
			preparationMonitor.cancel();
			preparationMonitor = null;
			cancelled.cancel(true);
		}
	}

	private void saveDatabase() {
		if (saving || !session.acceptDatabase(session.preparation(), preview)) {
			return;
		}
		var accepted = session.beginFinish();
		if (accepted == null) {
			return;
		}
		boolean setDefault = project.isSelected();
		boolean ingestProgram = accepted.allowsIngest() && ingest.isSelected();
		saving = true;
		summary.setText(describe(accepted) + "\n\nSaving the database configuration...");
		new SwingWorker<Void, Void>() {
			@Override
			protected Void doInBackground() throws IOException {
				accepted.save();
				return null;
			}

			@Override
			protected void done() {
				preview = null;
				try {
					get();
					saved(accepted, setDefault, ingestProgram);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					saveFailed(accepted, e, "Database configuration interrupted.");
				}
				catch (ExecutionException e) {
					saveFailed(accepted, e.getCause(),
						"Unable to save the database. " + detail(e.getCause()));
				}
				finally {
					saving = false;
					refresh();
				}
			}
		}.execute();
	}

	private void saved(PendingDatabase accepted, boolean setDefault, boolean ingestProgram) {
		exit = Exit.FINISHED;
		savedWithAddRestriction = !accepted.allowsIngest();
		String saved = describe(accepted) + "\n\nDatabase configuration saved.";
		String note;
		try {
			note = finish.finish(getComponent(), accepted.config(), setDefault, ingestProgram);
		}
		catch (RuntimeException e) {
			finishCallbackFailed = true;
			// Callback exception messages and causes can contain credentials.
			var trace = new StringBuilder("Setup actions failed after the database was saved: ")
				.append(e.getClass().getName());
			for (StackTraceElement frame : e.getStackTrace()) {
				trace.append("\n\tat ").append(frame);
			}
			Msg.error(this, trace.toString());
			summary.setText(saved + "\nGhidra could not complete the final setup actions (" +
				e.getClass().getSimpleName() + "). See the Ghidra log for details.");
			summary.setCaretPosition(0);
			return;
		}
		summary.setText(saved +
			(setDefault ? "" : "\nProject default left as configured.") +
			(ingestProgram ? "" : "\nProgram ingest skipped.") +
			(note == null || note.isBlank() ? "" : "\n" + note) +
			"\n\nTo search, use BSim > Search Functions With Embeddings...");
		summary.setCaretPosition(0);
	}

	private void saveFailed(PendingDatabase accepted, Throwable failure, String message) {
		session.finishFailed(accepted, failure);
		if (session.step() == DATABASE) {
			databaseStatus.setText(message + "\nSelect Next to review and retry Finish.");
			databaseStatus.setCaretPosition(0);
		}
		else {
			checkStatus.setText(message + "\nRun the check again before retrying Finish.");
			checkStatus.setCaretPosition(0);
		}
	}

	@Override
	protected void cancelCallback() {
		close();
	}

	@Override
	protected void escapeCallback() {
		close();
	}

	@Override
	public void close() {
		if (saving || closed) {
			return;
		}
		closed = true;
		stopCheck();
		cancelPreparation();
		session.cancel();
		preview = null;
		super.close();
	}

	private void openRecipes() {
		URI uri = SetupWizardResources.recipeIndex(moduleRoot, releasePage);
		try {
			browse.accept(uri);
		}
		catch (RuntimeException e) {
			directions.setText("Open the deployment recipes manually:\n" +
				ModelServerEmbeddingProvider.redactDiagnostic(uri.toASCIIString()));
			directions.setCaretPosition(0);
		}
	}

	private static void browseDesktop(URI uri) {
		if (!Desktop.isDesktopSupported() || !Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
			throw new UnsupportedOperationException();
		}
		try {
			Desktop.getDesktop().browse(uri);
		}
		catch (IOException e) {
			throw new UncheckedIOException(e);
		}
	}

	private String address() {
		return server.getText().trim();
	}

	private String directoryText() {
		return directory.getEditor().getItem().toString().trim();
	}

	private static String describe(PendingDatabase database) {
		var config = database.config();
		return "Database folder: " + config.directory() + "\nModel: " + database.displayModel() + "\n" +
			(database.decision().addAllowed() ? "" : "Adding functions is refused for this configuration.\n") +
			identityMessage(database);
	}

	private static String identityMessage(PendingDatabase database) {
		String message = ModelServerEmbeddingProvider.redactDiagnostic(database.decision().message());
		if (database.needsConsentBeforeIngest()) {
			return message + "\nAdding functions requires consent to record the server's custom model. " +
				"To review and give consent, use BSim > Embedding > Add Current Program to Database.";
		}
		return message;
	}

	private static String detail(Throwable cause) {
		String message = cause.getMessage();
		return ModelServerEmbeddingProvider.redactDiagnostic(message == null || message.isBlank()
			? cause.getClass().getSimpleName() : message);
	}

	private static JPanel stack() {
		var panel = new JPanel();
		panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
		panel.setAlignmentX(Component.LEFT_ALIGNMENT);
		return panel;
	}

	private static JPanel buttonRow(JButton button) {
		var panel = new JPanel(new FlowLayout(FlowLayout.LEADING, 0, 4));
		panel.setAlignmentX(Component.LEFT_ALIGNMENT);
		panel.add(button);
		return panel;
	}

	private static JTextArea text(int rows, String name) {
		var area = named(new JTextArea(rows, 48), name);
		area.setEditable(false);
		area.setLineWrap(true);
		area.setWrapStyleWord(true);
		area.setAlignmentX(Component.LEFT_ALIGNMENT);
		return area;
	}

	private static <T extends JComponent> T named(T component, String name) {
		component.setName(name);
		return component;
	}

	private static void watchText(JTextField field, Runnable edited) {
		field.getDocument().addDocumentListener(new DocumentListener() {
			@Override
			public void insertUpdate(DocumentEvent event) {
				edited.run();
			}

			@Override
			public void removeUpdate(DocumentEvent event) {
				edited.run();
			}

			@Override
			public void changedUpdate(DocumentEvent event) {
				edited.run();
			}
		});
	}
}
