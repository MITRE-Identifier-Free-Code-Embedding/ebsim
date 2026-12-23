package ghidra.features.bsim.embedding;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.engine.EngineSettings;
import ghidra.features.bsim.embedding.engine.GhidraEngineLog;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.mcp.*;
import ghidra.features.bsim.embedding.mcp.tools.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.prefs.Preferences;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.text.BadLocationException;

import docking.action.ToggleDockingAction;
import docking.action.builder.ActionBuilder;
import docking.action.builder.ToggleActionBuilder;
import docking.widgets.fieldpanel.field.Field;
import docking.widgets.fieldpanel.support.FieldLocation;
import generic.theme.GIcon;
import ghidra.app.CorePluginPackage;
import ghidra.app.context.ListingActionContext;
import ghidra.app.decompiler.ClangFuncNameToken;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.component.ClangTextField;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.decompiler.component.hover.DecompilerHoverService;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.plugin.core.decompile.DecompilerActionContext;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;
import ghidra.util.HelpLocation;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.*;

/**
 * Adds embedding-backed BSim actions without replacing native BSim.
 */
//@formatter:off
@PluginInfo(
	category = "Search",
	description = "Adds a pseudo-C model-server workflow for embedding BSim search",
	packageName = CorePluginPackage.NAME,
	shortDescription = "Embedding BSim Search",
	servicesProvided = { DecompilerHoverService.class },
	status = PluginStatus.RELEASED)
//@formatter:on
public abstract class EmbeddingBSimPlugin extends ProgramPlugin {

	private static final GIcon ICON = new GIcon("icon.bsim.query.dialog.provider");
	private static final String DEFAULT_SERVER_ADDRESS = "http://localhost:8000/v1/models";
	private static final String LAST_REMOTE_SERVER_KEY = "lastRemoteServerAddress";
	private static final int DEFAULT_DIMENSION = 64;
	static final int DEFAULT_MAX_MATCHES = 100;
	private static final String DECOMPILER_HOVER_ENABLED_KEY = "decompilerHoverEnabled";
	private static final String RECENT_DATABASE_DIRECTORIES_KEY = "recentDatabaseDirectories";
	private static final int MAX_RECENT_DATABASE_DIRECTORIES = 8;

	private static final Preferences PREFERENCES = EngineSettings.isIsolated()
		? new SessionPreferences() : Preferences.userNodeForPackage(EmbeddingBSimPlugin.class);
	/** Shared by every tool window, so a session-only key typed in one is seen by all. */
	private static final ApiKeyStore API_KEYS = new ApiKeyStore(PREFERENCES.node("serverAuth"));
	private final Preferences preferences = PREFERENCES;
	final Set<EmbeddingBSimResultsProvider> providers = new HashSet<>();
	volatile Task currentTask;
	volatile SourceMatchUndoBatch lastSourceMatchUndo;
	private volatile long renameProgramGeneration;
	private JDialog storedMatchReviewDialog;
	private final EmbeddingDecompilerHover hoverService;
	private final SetupWizardEntry setupWizard;
	private ToggleDockingAction hoverToggleAction;
	private EbsimMcpOptions mcpOptions;
	private Program reportedMcpProgram;

	public EmbeddingBSimPlugin(PluginTool tool) {
		super(tool);
		setupWizard = new SetupWizardEntry(tool);
		hoverService = new EmbeddingDecompilerHover(this,
			preferences.getBoolean(DECOMPILER_HOVER_ENABLED_KEY, false));
		registerServiceProvided(DecompilerHoverService.class, hoverService);
	}

	@Override
	protected void init() {
		GhidraEngineLog.install();
		API_KEYS.installAsLookup();
		createActions();
		startMcpServer();
	}

	private void startMcpServer() {
		EbsimMcpManager manager = EbsimMcpManager.getInstance();
		manager.registerTool(new DbStatusTool());
		manager.registerTool(new SearchTool());
		manager.registerTool(new ReverseSearchTool());
		manager.registerTool(new PlanRenamesTool());
		reportMcpProgram(currentProgram);
		mcpOptions = new EbsimMcpOptions(tool, manager);
		manager.ensureStarted();
	}

	@Override
	protected void programActivated(Program program) {
		super.programActivated(program);
		reportMcpProgram(program);
	}

	@Override
	protected void programDeactivated(Program program) {
		super.programDeactivated(program);
		renameProgramGeneration++;
		if (storedMatchReviewDialog != null) {
			storedMatchReviewDialog.dispose();
		}
		if (program == reportedMcpProgram) {
			reportMcpProgram(null);
		}
	}

	/**
	 * Reports {@code program} to the process-wide {@link EbsimMcpManager} as the
	 * program this window/instance currently has active, deactivating whatever
	 * this window previously reported. A no-op when {@code program} is already
	 * the currently reported program, so redundant activations of the same
	 * program (e.g. both the {@link #startMcpServer()} seed and a framework
	 * {@link #programActivated(Program)} callback firing for the same
	 * already-open program) do not double-count it in the manager's refcount.
	 */
	private void reportMcpProgram(Program program) {
		reportedMcpProgram =
			EbsimMcpManager.getInstance().reportProgram(reportedMcpProgram, program);
	}

	private void createActions() {
		new ActionBuilder("Embedding BSim Setup Guide", getName())
				.menuPath("BSim", "Embedding", "Set Up Embedding BSim...")
				.description("Check an embedding model and set up a local database")
				.onAction(c -> showSetupWizard(false, () -> {}))
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Configure Database", getName())
				.menuPath("BSim", "Embedding", "Configure Database...")
				.description("Create or select a local embedding BSim database")
				.helpLocation(new HelpLocation(getName(), "Configure_Embedding_BSim"))
				.onAction(c -> configureDatabase())
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Database Status", getName())
				.menuPath("BSim", "Embedding", "Database Status...")
				.description("Show the active embedding database, model, and stored data sources")
				.helpLocation(new HelpLocation(getName(), "Database_Status_Embedding_BSim"))
				.onAction(c -> showDatabaseStatus())
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Built-in Engine", getName())
				.menuPath("BSim", "Embedding", "Built-in Engine...")
				.description("Show built-in engine status and manage its settings and cache")
				.onAction(c -> showBuiltinEngine(tool.getToolFrame()))
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Set Project Default Database", getName())
				.menuPath("BSim", "Embedding", "Set Current Database As Project Default...")
				.description("Remember the active embedding database as the default for this Ghidra project")
				.helpLocation(new HelpLocation(getName(), "Set_Project_Default_Embedding_BSim"))
				.onAction(c -> setCurrentDatabaseAsProjectDefault())
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Clear Project Default Database", getName())
				.menuPath("BSim", "Embedding", "Clear Project Default Database...")
				.description("Remove this Ghidra project's embedding database default")
				.helpLocation(new HelpLocation(getName(), "Clear_Project_Default_Embedding_BSim"))
				.onAction(c -> clearProjectDefaultDatabase())
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Ingest Current Program", getName())
				.menuPath("BSim", "Embedding", "Add Current Program to Database")
				.description("Embed and ingest all functions in the active program")
				.helpLocation(new HelpLocation(getName(), "Ingest_Embedding_BSim"))
				.enabledWhen(c -> currentProgram != null)
				.onAction(c -> ingestCurrentProgram())
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Ingest GitHub Repository", getName())
				.menuPath("BSim", "Embedding", "Ingest GitHub Repository...")
				.description("Download, parse, embed, and ingest public C/C++ source from GitHub")
				.helpLocation(new HelpLocation(getName(), "Ingest_GitHub_Embedding_BSim"))
				.onAction(c -> ingestGithubRepository())
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Ingest Local Git Repository", getName())
				.menuPath("BSim", "Embedding", "Ingest Local Git Repository...")
				.description("Export, parse, embed, and ingest C/C++ source from a local git clone or mirror")
				.helpLocation(new HelpLocation(getName(), "Ingest_Local_Git_Embedding_BSim"))
				.onAction(c -> ingestLocalGitRepository())
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Ingest Local Source Directory", getName())
				.menuPath("BSim", "Embedding", "Ingest Local Source Directory...")
				.description("Parse, embed, and ingest local C/C++ source")
				.helpLocation(new HelpLocation(getName(), "Ingest_Local_Source_Embedding_BSim"))
				.onAction(c -> ingestLocalSourceDirectory())
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Remove Data Source", getName())
				.menuPath("BSim", "Embedding", "Remove Data Source...")
				.description("Remove a stored program or source repository from the embedding database")
				.helpLocation(new HelpLocation(getName(), "Remove_Data_Source_Embedding_BSim"))
				.onAction(c -> removeDataSource())
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Reverse Search Stored Function", getName())
				.menuPath("BSim", "Embedding", "Reverse Search Stored Function...")
				.description("Use a stored embedding record as the query and rank database matches")
				.helpLocation(new HelpLocation(getName(), "Reverse_Search_Embedding_BSim"))
				.onAction(c -> reverseSearchStoredFunction())
				.buildAndInstall(tool);

			new ActionBuilder("Embedding BSim Apply Stored Match Names", getName())
					.menuPath("BSim", "Embedding", "Apply Stored Match Names to Current Program...")
					.description("Rename current program functions from filtered top stored matches")
					.helpLocation(new HelpLocation(getName(), "Apply_Source_Match_Names_Embedding_BSim"))
					.enabledWhen(c -> currentProgram != null)
					.onAction(c -> applySourceMatchNames())
					.buildAndInstall(tool);

			new ActionBuilder("Embedding BSim Undo Stored Match Names", getName())
					.menuPath("BSim", "Embedding", "Undo Last Stored Match Names")
					.description("Restore function names from the last stored-match rename batch")
					.helpLocation(new HelpLocation(getName(), "Undo_Source_Match_Names_Embedding_BSim"))
					.enabledWhen(c -> currentProgram != null)
					.onAction(c -> undoLastSourceMatchNames())
				.buildAndInstall(tool);

			hoverToggleAction =
				new ToggleActionBuilder("Embedding BSim Decompiler Hover", getName())
						.menuPath("BSim", "Embedding", "Show Stored Matches on Decompiler Hover")
						.description("Show closest non-current stored embedding matches when hovering over the current decompiler function name")
						.helpLocation(new HelpLocation(getName(), "Decompiler_Hover_Embedding_BSim"))
						.selected(isDecompilerHoverEnabled())
						.onAction(c -> setDecompilerHoverEnabled(!isDecompilerHoverEnabled()))
						.buildAndInstall(tool);

			new ActionBuilder("Embedding BSim Search Functions", getName())
					.menuPath("BSim", "Search Functions With Embeddings...")
					.menuIcon(ICON)
				.toolBarIcon(ICON)
				.toolBarGroup("View", "Bsim")
				.description("Search the configured embedding BSim database")
				.helpLocation(new HelpLocation(getName(), "Search_Embedding_BSim"))
				.enabledWhen(c -> currentProgram != null)
				.onAction(c -> searchFunctions(getSelectedFunctions()))
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Search From Listing", getName())
				.popupMenuPath("BSim", "Search Function(s) With Embeddings")
				.popupMenuGroup("ZZZ")
				.description("Search selected listing functions with embedding BSim")
				.withContext(ListingActionContext.class)
				.enabledWhen(this::canSearchFunctionsInListing)
				.onAction(c -> searchFunctions(getSelectedFunctions(c)))
				.buildAndInstall(tool);

		new ActionBuilder("Embedding BSim Search From Decompiler", getName())
				.popupMenuPath("BSim", "Search Function With Embeddings")
				.popupMenuGroup("ZZZ")
				.description("Search the decompiler function with embedding BSim")
				.withContext(DecompilerActionContext.class)
				.enabledWhen(this::isDecompilerOnFunction)
					.onAction(c -> searchFunctions(getFunctions(c)))
					.buildAndInstall(tool);
		}

	private boolean isDecompilerHoverEnabled() {
		return hoverService != null && hoverService.isEnabled();
	}

	private void setDecompilerHoverEnabled(boolean enabled) {
		preferences.putBoolean(DECOMPILER_HOVER_ENABLED_KEY, enabled);
		hoverService.setEnabled(enabled);
		if (hoverToggleAction != null) {
			hoverToggleAction.setSelected(enabled);
		}
		if (!enabled) {
			clearHoverMatchCache();
		}
	}

	void clearHoverMatchCache() {
		hoverService.clearCache();
	}

	private void showSetupWizard(boolean automatic, Runnable onShown) {
		Project originalProject = tool.getProject();
		Path specPath = projectDefaultSpecPath();
		Program originalProgram = currentProgram;
		var finish = new SetupWizardEntry.FinishActions(originalProgram, () -> currentProgram,
			() -> currentTask != null,
			(parent, config) -> saveWizardProjectDefault(parent, originalProject, specPath, config),
			this::saveConfig, this::clearHoverMatchCache, this::launchProgramIngest);
		var exit = setupWizard.openGuide(() -> SetupWizardDialog.show(tool.getToolFrame(), API_KEYS,
			setupWizard.releasePage(), recentDatabaseDirectories(getConfiguredDirectory()),
			specPath != null, originalProgram != null, automatic, onShown, finish));
		if (exit == SetupWizardDialog.Exit.FINISHED) {
			finish.launchQueuedIngest(reason ->
				Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Setup", reason));
		}
	}

	private boolean saveWizardProjectDefault(Component parent, Project originalProject, Path specPath,
			EmbeddingDatabaseConfig config) throws IOException {
		if (specPath == null || originalProject != tool.getProject() ||
			!specPath.equals(projectDefaultSpecPath())) {
			return false;
		}
		var write = new FutureTask<Void>(() -> {
			ProjectDefaultDatabaseSpec.fromConfig(specPath, config).save();
			return null;
		});
		new TaskLauncher(new Task("Save Embedding BSim Project Default", false, false, true) {
			@Override
			public void run(TaskMonitor monitor) {
				write.run();
			}
		}, parent, 0);
		if (!write.isDone()) {
			write.cancel(false);
			throw new IOException("The project-default save task did not run.");
		}
		try {
			write.get();
			return true;
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException(e);
		}
		catch (ExecutionException e) {
			throw new IOException(e.getCause());
		}
	}

	private void configureDatabase() {
		ConfiguredDatabase selected = askForDatabaseConfig();
		if (selected == null) {
			return;
		}
		EmbeddingDatabaseConfig config = selected.config();
		Component frame = tool.getToolFrame();
		try {
			IdentityReport identity = IdentityGuard.report(config);
			saveConfig(config);
			clearHoverMatchCache();
			Msg.showInfo(this, frame, "Embedding BSim Database",
				"Configured embedding BSim database:\n" + config.directory() + "\n\n" +
					"Model: " + config.modelId() + "\n" +
					"Dimension: " + config.dimension() + "\n" +
					"Identity: " + IdentityText.statusLine(identity) + "\n\n" +
					(selected.engineStatus().isBlank() ? "" : selected.engineStatus() + "\n\n") +
					projectDefaultStatusLine(config));
		}
		catch (RuntimeException e) {
			Msg.showError(this, frame, "Embedding BSim Configuration Error",
				"Unable to configure embedding BSim database", e);
		}
	}

	private record ConfiguredDatabase(EmbeddingDatabaseConfig config, String engineStatus) {}

	private ConfiguredDatabase askForDatabaseConfig() {
		Component parent = tool.getToolFrame();
		Path existingPath = getConfiguredDirectory();
		ProjectDefaultDatabaseSpec projectDefault = loadProjectDefaultSpecQuietly();
		return askForDatabaseConfigInput(parent, existingPath, projectDefault);
	}

	private ConfiguredDatabase askForDatabaseConfigInput(Component parent, Path existingPath,
			ProjectDefaultDatabaseSpec projectDefault) {
		JComboBox<String> directoryComboBox =
			new JComboBox<>(recentDatabaseDirectories(existingPath).toArray(new String[0]));
		directoryComboBox.setEditable(true);
		directoryComboBox.setPrototypeDisplayValue("/path/to/embedding-bsim/database/directory/with-room");
		Path suggestedPath = existingPath != null ? existingPath :
			projectDefault == null ? null : projectDefault.databaseDirectory();
		if (suggestedPath != null) {
			directoryComboBox.setSelectedItem(suggestedPath.toAbsolutePath().toString());
		}
		String suggestedServer = existingPath == null && projectDefault != null ?
			projectDefault.serverAddress() : preferences.get("serverAddress", DEFAULT_SERVER_ADDRESS);
		boolean builtinSelected = BuiltinAddress.isBuiltin(suggestedServer);
		JRadioButton remote = new JRadioButton("Server URL", !builtinSelected);
		JRadioButton builtin = new JRadioButton("Run the model with Ghidra", builtinSelected);
		String projectServer = projectDefault == null ? "" : projectDefault.serverAddress();
		JTextField serverField = new JTextField(remoteServerSuggestion(suggestedServer,
			preferences.get(LAST_REMOTE_SERVER_KEY, ""), projectServer), 34);
		JButton browseButton = new JButton("Browse...");
		browseButton.addActionListener(e -> {
			JFileChooser chooser = new JFileChooser(existingPath == null ? null : existingPath.toFile());
			chooser.setDialogTitle("Select Embedding BSim Database Directory");
			chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
			if (chooser.showSaveDialog(parent) == JFileChooser.APPROVE_OPTION) {
				directoryComboBox.setSelectedItem(
					chooser.getSelectedFile().toPath().toAbsolutePath().toString());
			}
		});

		JPanel directoryPanel = new JPanel(new BorderLayout(6, 0));
		directoryPanel.add(directoryComboBox, BorderLayout.CENTER);
		directoryPanel.add(browseButton, BorderLayout.EAST);

		JTextArea note = new JTextArea(
			"Database selection is remembered for this Ghidra user/tool. " +
			projectDefaultSummaryLine(getSavedConfig(), projectDefault) + " Use Database Status " +
			"to verify the active database and stored data sources.");
		note.setEditable(false);
		note.setOpaque(false);
		note.setLineWrap(true);
		note.setWrapStyleWord(true);
		note.setRows(3);

		JTextArea serverStatus = new JTextArea(" ");
		serverStatus.setFont(UIManager.getFont("Label.font"));
		serverStatus.setEditable(false);
		serverStatus.setFocusable(false);
		serverStatus.setOpaque(false);
		serverStatus.setLineWrap(true);
		serverStatus.setWrapStyleWord(true);
		java.util.function.Supplier<String> remoteAddress =
			() -> builtin.isSelected() ? "" : serverField.getText().trim();
		ServerConnectionPanel connection = new ServerConnectionPanel(API_KEYS, remoteAddress);
		var tested = new TestedServer<DatabaseConnectionChecks.RemoteResult>(
			DatabaseConnectionChecks.RemoteResult::metadata);
		builtin.addItemListener(e -> {
			serverStatus.setText(" ");
			connection.syncKeyRows();
		});
		serverField.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
			@Override
			public void insertUpdate(javax.swing.event.DocumentEvent e) {
				serverChanged();
			}

			@Override
			public void removeUpdate(javax.swing.event.DocumentEvent e) {
				serverChanged();
			}

			@Override
			public void changedUpdate(javax.swing.event.DocumentEvent e) {
				serverChanged();
			}

			private void serverChanged() {
				serverStatus.setText(" ");
				tested.forget();
				connection.addressEdited();
			}
		});
		// Key rows move to the new server once the user leaves the address field (and before
		// any check reads them), not on every keystroke.
		serverField.addFocusListener(new java.awt.event.FocusAdapter() {
			@Override
			public void focusLost(java.awt.event.FocusEvent e) {
				if (!builtin.isSelected()) {
					connection.syncKeyRows();
				}
			}
		});

		ConfiguredDatabase[] selected = new ConfiguredDatabase[1];
		JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(parent),
			"Configure Embedding BSim Database", java.awt.Dialog.ModalityType.APPLICATION_MODAL);
		JButton okButton = new JButton("OK");
		JButton cancelButton = new JButton("Cancel");
		JButton testButton = new JButton("Test server");
		List<JButton> checkButtons = List.of(okButton, testButton);
		// Cancel and the close button stay active while a check runs. Backing out, or editing the
		// address, stops the check's result from applying key settings, reporting on another
		// address or opening a failure dialog. Closing the window disposes it.
		CheckOutcomeGate gate = new CheckOutcomeGate(dialog::isShowing,
			() -> builtin.isSelected() ? BuiltinAddress.PREFIX : serverField.getText());
		dialog.setDefaultCloseOperation(javax.swing.WindowConstants.DISPOSE_ON_CLOSE);
		dialog.addWindowListener(new java.awt.event.WindowAdapter() {
			@Override
			public void windowClosing(java.awt.event.WindowEvent e) {
				gate.cancel();
			}
		});
		okButton.addActionListener(e -> {
			String directoryText = Objects.toString(directoryComboBox.getSelectedItem(), "").trim();
			if (builtin.isSelected()) {
				if (directoryText.isBlank()) {
					Msg.showInfo(this, dialog, "Embedding BSim Database", "Choose a database directory.");
					return;
				}
				try {
					var result = runBuiltinEngine(dialog, gate, serverStatus, Path.of(directoryText));
					if (result != null) {
						var configuration = result.configuration();
						saveBuiltinConfiguration(dialog, gate, configuration::save, () -> {
							selected[0] = new ConfiguredDatabase(configuration.config(),
								DatabaseConnectionChecks.builtinStatus(result));
							dialog.dispose();
						}, error -> showConfigurationError(dialog, error));
					}
				}
				catch (RuntimeException failure) {
					showConfigurationError(dialog, failure);
				}
				return;
			}
			String serverAddress = remoteAddress.get();
			if (directoryText.isBlank() || serverAddress.isBlank()) {
				Msg.showInfo(this, dialog, "Embedding BSim Database",
					"Choose a database directory and enter an embedding server address.");
				return;
			}
			URI serverUri =
				DatabaseConnectionChecks.checkedServerUri(dialog, serverAddress, connection);
			if (serverUri == null) {
				return;
			}
			// Keep the checked credentials private until consent and the configuration write finish.
			ServerConnectionPanel.Snapshot snapshot = connection.snapshot();
			if (DatabaseConnectionChecks.typedKeyNotUsed(dialog, serverStatus, snapshot, serverUri)) {
				return;
			}
			ServerAuth.AuthSettings pending = snapshot.pendingSettings(serverUri);
			String model = connection.requestedModel();
			Path directory = Path.of(directoryText);
			Consumer<DatabaseConnectionChecks.RemoteResult> accept = checked -> {
				EmbeddingServerMetadata metadata = checked.metadata();
				EmbeddingDatabaseConfig config = new EmbeddingDatabaseConfig(directory,
					metadata.serverAddress(), metadata.modelId(), metadata.dimension());
				acceptConfiguration(dialog, gate, serverStatus, serverAddress, serverUri, snapshot,
					checked, config, () -> {
						selected[0] = new ConfiguredDatabase(config, "");
						dialog.dispose();
					});
			};
			var reused = tested.resultFor(serverAddress, model, pending);
			if (reused != null &&
				reused.fingerprint().verdict() != FingerprintResult.Verdict.CHECK_FAILED) {
				accept.accept(reused);
				return;
			}
			DatabaseConnectionChecks.runRemote(dialog, gate, serverStatus, connection, checkButtons,
				serverAddress, snapshot, () -> DatabaseConnectionChecks.identifyServer(
					serverAddress, model, ServerAuth.resolve(serverUri, System::getenv, pending)),
				accept, true);
		});
		cancelButton.addActionListener(e -> {
			gate.cancel();
			dialog.dispose();
		});
		testButton.addActionListener(e -> {
			if (builtin.isSelected()) {
				runBuiltinEngine(dialog, gate, serverStatus, null);
				return;
			}
			String serverAddress = remoteAddress.get();
			if (serverAddress.isBlank()) {
				Msg.showInfo(this, dialog, "Embedding BSim Database",
					"Choose a database directory and enter an embedding server address.");
				return;
			}
			URI serverUri =
				DatabaseConnectionChecks.checkedServerUri(dialog, serverAddress, connection);
			if (serverUri == null) {
				return;
			}
			ServerConnectionPanel.Snapshot snapshot = connection.snapshot();
			if (DatabaseConnectionChecks.typedKeyNotUsed(dialog, serverStatus, snapshot, serverUri)) {
				return;
			}
			ServerAuth.AuthSettings pending = snapshot.pendingSettings(serverUri);
			String model = connection.requestedModel();
			DatabaseConnectionChecks.runRemote(dialog, gate, serverStatus, connection, checkButtons,
				serverAddress, snapshot, () -> DatabaseConnectionChecks.identifyServer(
					serverAddress, model, ServerAuth.resolve(serverUri, System::getenv, pending)),
				checked -> {
					if (!tested.remember(serverAddress, snapshot, checked)) {
						serverStatus.setText(ServerCheckStatus.AUTH_CHANGED);
					}
				}, false);
		});
		dialog.getRootPane().setDefaultButton(okButton);

		JPanel content = ConfigureDatabaseLayout.content(directoryPanel, remote, builtin, serverField,
			serverStatus, connection, note, testButton, okButton, cancelButton);
		dialog.setContentPane(content);
		dialog.setMinimumSize(ConfigureDatabaseLayout.minimumDialogSize());
		dialog.setPreferredSize(ConfigureDatabaseLayout.preferredDialogSize());
		dialog.pack();
		try (ConfigureDatabaseDialogSizer sizer = ConfigureDatabaseDialogSizer.install(dialog, content)) {
			dialog.setLocationRelativeTo(parent);
			dialog.setVisible(true);
		}
		return selected[0];
	}

	private StartBuiltinEngineTask.Result runBuiltinEngine(JDialog dialog, CheckOutcomeGate gate,
			JTextArea status, Path directory) {
		var task = new StartBuiltinEngineTask(dialog, directory);
		return runBuiltinEngine(gate, status, task, () -> new TaskLauncher(task, dialog, 0),
			message -> Msg.showError(this, dialog, "Embedding BSim Configuration Error", message));
	}

	static StartBuiltinEngineTask.Result runBuiltinEngine(CheckOutcomeGate gate, JTextArea status,
			StartBuiltinEngineTask task, Runnable launch, Consumer<String> showError) {
		status.setText("Starting built-in engine...");
		launch.run();
		if (!gate.accepts(BuiltinAddress.PREFIX)) {
			return null;
		}
		var result = task.result();
		Exception failure = task.failure();
		if (result != null) {
			status.setText(DatabaseConnectionChecks.builtinStatus(result));
		}
		else if (failure instanceof IdentityRefusedException refusal) {
			status.setText(ModelServerEmbeddingProvider.redactDiagnostic(refusal.decision().message()));
		}
		else if (failure != null) {
			String detail = failure.getMessage();
			if (detail == null || detail.isBlank()) {
				detail = failure.getClass().getSimpleName();
				if (detail.isBlank()) {
					detail = failure.getClass().getName();
				}
			}
			status.setText("Built-in engine check failed: " +
				ModelServerEmbeddingProvider.redactDiagnostic(detail));
			showError.accept(status.getText());
		}
		else {
			status.setText("Built-in engine check cancelled.");
		}
		return result;
	}

	static void saveBuiltinConfiguration(Component parent, CheckOutcomeGate gate,
			ApiKeyStore.ConfigurationWrite save, Runnable onAccepted, Consumer<Exception> onFailure) {
		gate.applyIfAccepted(BuiltinAddress.PREFIX, () -> {
			var write = new FutureTask<Void>(() -> {
				save.save();
				return null;
			});
			new TaskLauncher(new Task("Save Embedding BSim Database", false, false, true) {
				@Override
				public void run(TaskMonitor monitor) {
					write.run();
				}
			}, parent, 0);
			try {
				write.get();
				onAccepted.run();
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				onFailure.accept(e);
			}
			catch (ExecutionException e) {
				onFailure.accept(e.getCause() instanceof Exception cause ? cause : e);
			}
		});
	}

	private void acceptConfiguration(JDialog dialog, CheckOutcomeGate gate, JTextArea status,
			String address, URI server, ServerConnectionPanel.Snapshot snapshot,
			DatabaseConnectionChecks.RemoteResult checked, EmbeddingDatabaseConfig config,
			Runnable onAccepted) {
		if (!gate.accepts(address) || !snapshot.isCurrent()) {
			status.setText(ServerCheckStatus.AUTH_CHANGED);
			return;
		}
		var preparation = new CompletableFuture<IdentityGuard.PreparedConfiguration>();
		TaskBuilder.withRunnable(monitor -> {
			try {
				var prepared = IdentityGuard.prepareConfigure(config, checked.provider(),
					checked.manifest(), checked.fingerprint(), IdentityText.askOnSwing(dialog, monitor));
				preparation.complete(monitor.isCancelled() ? null : prepared);
			}
			catch (Throwable e) {
				if (monitor.isCancelled()) {
					preparation.complete(null);
				}
				else {
					preparation.completeExceptionally(e);
				}
			}
		}).setTitle("Configure Embedding BSim Database")
			.setParent(dialog)
			.setHasProgress(false)
			.setLaunchDelay(0)
			.launchModal();

		if (!gate.accepts(address)) {
			return;
		}
		if (!snapshot.isCurrent()) {
			status.setText(ServerCheckStatus.AUTH_CHANGED);
			return;
		}
		try {
			var prepared = preparation.get();
			if (prepared != null &&
				!gate.applyIfAccepted(address, snapshot, server, prepared::save, onAccepted)) {
				status.setText(ServerCheckStatus.AUTH_CHANGED);
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
		catch (ExecutionException e) {
			if (e.getCause() instanceof IdentityRefusedException refusal) {
				Msg.showError(this, dialog, "Embedding BSim Configuration Error",
					refusal.decision().message());
			}
			else {
				showConfigurationError(dialog, e.getCause());
			}
		}
		catch (IOException | RuntimeException e) {
			showConfigurationError(dialog, e);
		}
	}

	private void showConfigurationError(Component parent, Throwable cause) {
		Msg.showError(this, parent, "Embedding BSim Configuration Error",
			"Unable to configure embedding BSim database", cause);
	}

	private void showDatabaseStatus() {
		if (checkBusy()) {
			return;
		}
		EmbeddingDatabaseConfig config = ensureConfiguredDatabase();
		if (config == null) {
			return;
		}
		DatabaseStatusTask task =
			new DatabaseStatusTask(this, config, currentProgram, loadProjectDefaultSpecQuietly());
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	void rebuildVectors(EmbeddingDatabaseConfig config, RebuildScope scope) {
		TaskLauncher.launch(new RebuildVectorsTask(this, config, scope, true));
	}

	/** Returns true if this invocation showed the one-time offer. Called by background tasks. */
	boolean offerReembed(EmbeddingDatabaseConfig config, IdentityReport report, TaskMonitor monitor)
			throws CancelledException {
		if (report.database().kind() != DatabaseIdentity.Kind.LEGACY_DIFFERING ||
			report.reembedOffered() || report.lockFile().isPresent()) {
			return false;
		}
		monitor.checkCancelled();
		Path dir = config.directory();
		try {
			DatabaseIdentity current = DatabaseIdentityFile.read(dir);
			if (current.kind() != DatabaseIdentity.Kind.LEGACY_DIFFERING) {
				return false;
			}
			BodyScanResult scan = current.scan();
			IdentityText.OfferAnswer answer = IdentityText.offerReembedOnSwing(
				tool.getToolFrame(), scan.differing(), scan.rows(), monitor,
				() -> DatabaseIdentityFile.claimReembedOffer(dir));
			monitor.checkCancelled();
			if (answer == IdentityText.OfferAnswer.ACCEPTED) {
				SwingUtilities.invokeLater(() -> TaskLauncher.launch(
					new RebuildVectorsTask(this, config, RebuildScope.DIFFERING_ROWS, false)));
			}
			return answer != IdentityText.OfferAnswer.NOT_SHOWN;
		}
		catch (IOException e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, tool.getToolFrame(),
				"Re-embed Stored Functions", "Unable to check or save the re-embed offer", e));
			return false;
		}
	}

	void showIngestRefusal(EmbeddingDatabaseConfig config, IdentityRefusedException refusal,
			TaskMonitor monitor) throws CancelledException {
		if (!offerReembed(config, IdentityGuard.report(config), monitor)) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, tool.getToolFrame(),
				"Embedding BSim Ingest Refused", refusal.decision().message()));
		}
	}

	private void setCurrentDatabaseAsProjectDefault() {
		EmbeddingDatabaseConfig config = getSavedConfig();
		if (config == null || !LocalEmbeddingBsimStore.isStore(config.directory())) {
			Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Project Default",
				"Configure an embedding database before setting a project default.");
			return;
		}
		Path specPath = projectDefaultSpecPath();
		if (specPath == null) {
			Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Project Default",
				"Project defaults are available only for saved, non-transient Ghidra projects.");
			return;
		}
		int result = JOptionPane.showConfirmDialog(tool.getToolFrame(),
			"Set the active embedding database as this project's default?\n\n" +
				"Database: " + config.directory().toAbsolutePath() + "\n" +
				"Model: " + config.modelId() + "\n" +
				"Dimension: " + config.dimension() + "\n\n" +
				"Spec file:\n" + specPath.toAbsolutePath(),
			"Embedding BSim Project Default", JOptionPane.OK_CANCEL_OPTION,
			JOptionPane.QUESTION_MESSAGE);
		if (result != JOptionPane.OK_OPTION) {
			return;
		}
		try {
			ProjectDefaultDatabaseSpec.fromConfig(specPath, config).save();
			Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Project Default",
				"Saved project default embedding database:\n" + config.directory().toAbsolutePath());
		}
		catch (IOException e) {
			Msg.showError(this, tool.getToolFrame(), "Embedding BSim Project Default Error",
				"Unable to save the project default database spec.", e);
		}
	}

	private void clearProjectDefaultDatabase() {
		Path specPath = projectDefaultSpecPath();
		if (specPath == null) {
			Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Project Default",
				"Project defaults are available only for saved, non-transient Ghidra projects.");
			return;
		}
		if (!Files.exists(specPath)) {
			Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Project Default",
				"This Ghidra project does not have an embedding database default.");
			return;
		}
		int result = JOptionPane.showConfirmDialog(tool.getToolFrame(),
			"Remove this project's embedding database default?\n\n" +
				specPath.toAbsolutePath(),
			"Embedding BSim Project Default", JOptionPane.OK_CANCEL_OPTION,
			JOptionPane.WARNING_MESSAGE);
		if (result != JOptionPane.OK_OPTION) {
			return;
		}
		try {
			Files.deleteIfExists(specPath);
			Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Project Default",
				"Removed the project default embedding database.");
		}
		catch (IOException e) {
			Msg.showError(this, tool.getToolFrame(), "Embedding BSim Project Default Error",
				"Unable to remove the project default database spec.", e);
		}
	}

	private void ingestCurrentProgram() {
		if (checkBusy()) {
			return;
		}
		EmbeddingDatabaseConfig config = ensureConfiguredDatabase();
		if (config == null) {
			return;
		}
		launchProgramIngest(currentProgram, config);
	}

	private void launchProgramIngest(Program program, EmbeddingDatabaseConfig config) {
		IngestTask task = new IngestTask(this, program, config);
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	private void ingestGithubRepository() {
		if (checkBusy()) {
			return;
		}
		EmbeddingDatabaseConfig config = ensureConfiguredDatabase();
		if (config == null) {
			return;
		}
		String url = JOptionPane.showInputDialog(tool.getToolFrame(),
			"Public GitHub repository URL. Use #ref or /tree/ref to choose a branch/tag.",
			"https://github.com/");
		if (url == null || url.isBlank()) {
			return;
		}
		SourceRepoIngestTask task = new SourceRepoIngestTask(this, config, RepoIngestSource.github(url));
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	private void ingestLocalGitRepository() {
		if (checkBusy()) {
			return;
		}
		EmbeddingDatabaseConfig config = ensureConfiguredDatabase();
		if (config == null) {
			return;
		}
		JFileChooser chooser = new JFileChooser();
		chooser.setDialogTitle("Select Local Git Repository or Mirror");
		chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
		int choice = chooser.showOpenDialog(tool.getToolFrame());
		if (choice != JFileChooser.APPROVE_OPTION) {
			return;
		}
		Path repoPath = chooser.getSelectedFile().toPath();
		String ref = JOptionPane.showInputDialog(tool.getToolFrame(),
			"Git ref, branch, tag, or commit to export. Leave blank for HEAD.",
			"HEAD");
		if (ref == null) {
			return;
		}
		String defaultLabel = repoPath.getFileName() == null ? "" :
			repoPath.getFileName().toString().replaceFirst("\\.git$", "");
		String label = JOptionPane.showInputDialog(tool.getToolFrame(),
			"Repository label shown in results. Leave blank to use git remote or directory name.",
			defaultLabel);
		if (label == null) {
			return;
		}
		SourceRepoIngestTask task = new SourceRepoIngestTask(this, config,
			RepoIngestSource.localGit(repoPath, ref.trim(), label.trim()));
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	private void ingestLocalSourceDirectory() {
		if (checkBusy()) {
			return;
		}
		EmbeddingDatabaseConfig config = ensureConfiguredDatabase();
		if (config == null) {
			return;
		}
		JFileChooser chooser = new JFileChooser();
		chooser.setDialogTitle("Select C/C++ Source Directory");
		chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
		int choice = chooser.showOpenDialog(tool.getToolFrame());
		if (choice != JFileChooser.APPROVE_OPTION) {
			return;
		}
		SourceRepoIngestTask task = new SourceRepoIngestTask(this, config,
			RepoIngestSource.local(chooser.getSelectedFile().toPath()));
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	private void removeDataSource() {
		if (checkBusy()) {
			return;
		}
		EmbeddingDatabaseConfig config = ensureConfiguredDatabase();
		if (config == null) {
			return;
		}
		RemoveDataSourceTask task = new RemoveDataSourceTask(this, config);
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	private void reverseSearchStoredFunction() {
		if (checkBusy()) {
			return;
		}
		EmbeddingDatabaseConfig config = ensureConfiguredDatabase();
		if (config == null) {
			return;
		}
		ReverseSearchTask task = new ReverseSearchTask(this, currentProgram, config);
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	void reverseSearchSelectedStoredFunction(Program program, EmbeddingDatabaseConfig config,
			StoredFunctionPickerDialog.Selection selection) {
		if (selection == null || checkBusy()) {
			return;
		}
		StoredFunctionReverseQueryTask task =
			new StoredFunctionReverseQueryTask(this, program, config, selection);
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	private void applySourceMatchNames() {
		if (checkBusy()) {
			return;
		}
		EmbeddingDatabaseConfig config = ensureConfiguredDatabase();
		if (config == null) {
			return;
		}
		Program program = currentProgram;
		long generation = renameProgramGeneration;
		SourceMatchNameOptions options = askForSourceMatchNameOptions(config);
		if (options == null || !isRenameProgramCurrent(program, generation)) {
			return;
		}
		ApplySourceMatchNamesTask task =
			new ApplySourceMatchNamesTask(this, program, config, options, generation);
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	boolean isRenameProgramCurrent(Program program, long generation) {
		return generation == renameProgramGeneration && program != null && program == currentProgram &&
			!program.isClosed();
	}

	private void undoLastSourceMatchNames() {
		if (checkBusy()) {
			return;
		}
		Program program = currentProgram;
		SourceMatchUndoBatch batch = lastSourceMatchUndo;
		if (program == null || batch == null || batch.program() != program ||
			batch.undoRecords().isEmpty()) {
			Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Undo Stored Match Names",
				"No stored-match rename batch is available to undo for the current program.");
			return;
		}
		Optional<ConfirmedSourceMatchUndo> confirmed = confirmUndoSourceMatchNames(program, batch);
		if (confirmed.isEmpty()) {
			return;
		}
		UndoSourceMatchNamesTask task = new UndoSourceMatchNamesTask(this, confirmed.get());
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	private void searchFunctions(List<Function> functions) {
		if (checkBusy()) {
			return;
		}
		if (functions.isEmpty()) {
			Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Search",
				"No function is selected or under the current cursor.");
			return;
		}
		EmbeddingDatabaseConfig config = ensureConfiguredDatabase();
		if (config == null) {
			return;
		}
		SearchTask task = new SearchTask(this, currentProgram, functions, config);
		currentTask = task;
		task.addTaskListener(new ClearCurrentTaskListener(this));
		TaskLauncher.launch(task);
	}

	private boolean checkBusy() {
		if (currentTask == null) {
			return false;
		}
		Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Busy",
			"An embedding BSim task is already running.");
		return true;
	}

	private EmbeddingDatabaseConfig ensureConfiguredDatabase() {
		return setupWizard.resolve(getSavedConfig(), this::offerProjectDefaultDatabase,
			onShown -> showSetupWizard(true, onShown), this::offerConfigureDatabase);
	}

	private EmbeddingDatabaseConfig offerProjectDefaultDatabase() {
		ProjectDefaultDatabaseSpec projectDefault = loadProjectDefaultSpecQuietly();
		if (projectDefault != null) {
			EmbeddingDatabaseConfig defaultConfig = projectDefault.toConfig();
			if (LocalEmbeddingBsimStore.isStore(defaultConfig.directory())) {
				int useDefault = JOptionPane.showConfirmDialog(tool.getToolFrame(),
					"No active embedding BSim database is configured.\n\n" +
						"Use this project's default database?\n" +
						defaultConfig.directory().toAbsolutePath(),
					"Embedding BSim Database", JOptionPane.YES_NO_OPTION,
					JOptionPane.QUESTION_MESSAGE);
				if (useDefault == JOptionPane.YES_OPTION) {
					saveConfig(defaultConfig);
					clearHoverMatchCache();
					return defaultConfig;
				}
			}
			else {
				Msg.showInfo(this, tool.getToolFrame(), "Embedding BSim Database",
					"This project has a default embedding database, but it is not available:\n" +
						defaultConfig.directory().toAbsolutePath());
			}
		}
		return null;
	}

	private EmbeddingDatabaseConfig offerConfigureDatabase() {
		int result = JOptionPane.showConfirmDialog(tool.getToolFrame(),
			"No embedding BSim database is configured. Configure one now?",
			"Embedding BSim Database", JOptionPane.YES_NO_OPTION);
		if (result != JOptionPane.YES_OPTION) {
			return null;
		}
		configureDatabase();
		EmbeddingDatabaseConfig config = getSavedConfig();
		if (config != null && LocalEmbeddingBsimStore.isStore(config.directory())) {
			return config;
		}
		return null;
	}

	private Path projectDefaultSpecPath() {
		Project project = tool.getProject();
		if (project == null || project.isClosed()) {
			return null;
		}
		ProjectLocator locator = project.getProjectLocator();
		if (locator == null || locator.isTransient()) {
			return null;
		}
		File markerFile = locator.getMarkerFile();
		if (markerFile != null) {
			Path markerPath = markerFile.toPath().toAbsolutePath();
			return markerPath.resolveSibling(locator.getName() +
				ProjectDefaultDatabaseSpec.FILE_SUFFIX);
		}
		String location = locator.getLocation();
		if (location == null || location.isBlank()) {
			return null;
		}
		return Path.of(location).toAbsolutePath()
				.resolve(locator.getName() + ProjectDefaultDatabaseSpec.FILE_SUFFIX);
	}

	private ProjectDefaultDatabaseSpec loadProjectDefaultSpecQuietly() {
		Path specPath = projectDefaultSpecPath();
		if (specPath == null || !Files.exists(specPath)) {
			return null;
		}
		try {
			return ProjectDefaultDatabaseSpec.load(specPath);
		}
		catch (IOException | IllegalArgumentException e) {
			Msg.warn(this, "Unable to load Embedding BSim project default spec: " + specPath, e);
			return null;
		}
	}

	private String projectDefaultStatusLine(EmbeddingDatabaseConfig activeConfig) {
		return projectDefaultSummaryLine(activeConfig, loadProjectDefaultSpecQuietly());
	}

	private static String projectDefaultSummaryLine(EmbeddingDatabaseConfig activeConfig,
			ProjectDefaultDatabaseSpec projectDefault) {
		if (projectDefault == null) {
			return "Project default: not set.";
		}
		String status = activeConfig == null ? "available" :
			projectDefault.matches(activeConfig) ? "matches active database" :
				"differs from active database";
		return "Project default: " + projectDefault.databaseDirectory().toAbsolutePath() +
			" (" + status + ").";
	}

	private SourceMatchNameOptions askForSourceMatchNameOptions(EmbeddingDatabaseConfig config) {
		var form = new SourceMatchNameOptionsForm(config.directory());

		SourceMatchNameOptions[] selected = new SourceMatchNameOptions[1];
		JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(tool.getToolFrame()),
			"Apply Stored Match Names", java.awt.Dialog.ModalityType.APPLICATION_MODAL);
		JButton okButton = new JButton("Find candidates");
		JButton cancelButton = new JButton("Cancel");
		okButton.addActionListener(event -> {
			try {
				form.minBinaryTokens.commitEdit();
				form.minMatchTokens.commitEdit();
				form.minMargin.commitEdit();
			}
			catch (java.text.ParseException e) {
				Msg.showError(this, dialog, "Invalid rename filter",
					"Enter non-negative token counts and a margin between 0 and 1.");
				return;
			}
			Object selectedMutual = form.mutualFilter.getSelectedItem();
			Object selectedMode = form.sourceMode.getSelectedItem();
			selected[0] = new SourceMatchNameOptions(
				(Integer) form.minBinaryTokens.getValue(),
				(Integer) form.minMatchTokens.getValue(),
				0.0,
				form.matchFilter.getText().trim(),
				selectedMutual instanceof MutualTopFilter filter ? filter : MutualTopFilter.ALL,
				selectedMode instanceof SourceMatchSourceMode mode ? mode :
					SourceMatchSourceMode.ALL_NAME_SOURCES,
				form.overwriteExistingNames.isSelected(),
				((Number) form.minMargin.getValue()).doubleValue());
			dialog.dispose();
		});
		cancelButton.addActionListener(event -> dialog.dispose());
		dialog.getRootPane().setDefaultButton(okButton);

		JPanel buttons = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.RIGHT, 8, 0));
		buttons.setBorder(BorderFactory.createEmptyBorder(0, 12, 12, 12));
		buttons.add(okButton);
		buttons.add(cancelButton);

		JPanel content = new JPanel(ConfigureDatabaseLayout.wrappingBorderLayout());
		content.add(form, BorderLayout.CENTER);
		content.add(buttons, BorderLayout.SOUTH);
		dialog.setContentPane(content);
		Dimension minimum = new Dimension(620, 0);
		dialog.setMinimumSize(minimum);
		dialog.setPreferredSize(new Dimension(700, 340));
		dialog.pack();
		try (ConfigureDatabaseDialogSizer sizer =
			ConfigureDatabaseDialogSizer.install(dialog, content, minimum)) {
			dialog.setLocationRelativeTo(tool.getToolFrame());
			dialog.setVisible(true);
		}
		return selected[0];
	}

	static final class SourceMatchNameOptionsForm extends JPanel {
		final JSpinner minBinaryTokens;
		final JSpinner minMatchTokens;
		final JSpinner minMargin;
		final JTextField matchFilter;
		final JComboBox<MutualTopFilter> mutualFilter;
		final JComboBox<SourceMatchSourceMode> sourceMode;
		final JCheckBox overwriteExistingNames;
		final JTextArea note;

		SourceMatchNameOptionsForm(Path directory) {
			SourceMatchNameOptions defaults = SourceMatchNameOptions.defaults();
			minBinaryTokens =
				new JSpinner(new SpinnerNumberModel(defaults.minBinaryTokens(), 0, 100000, 1));
			minMatchTokens =
				new JSpinner(new SpinnerNumberModel(defaults.minSourceTokens(), 0, 100000, 1));
			minMargin = new JSpinner(new SpinnerNumberModel(0.020, 0.0, 1.0, 0.005));
			minMargin.setEditor(new JSpinner.NumberEditor(minMargin, "0.000"));
			String marginHelp = "Minimum score difference between the best name source and the runner-up.";
			minMargin.setToolTipText(marginHelp);
			minMargin.getAccessibleContext().setAccessibleDescription(marginHelp);
			matchFilter = new JTextField(24);
			mutualFilter =
				new JComboBox<>(MutualTopFilter.values());
			sourceMode =
				new JComboBox<>(SourceMatchSourceMode.values());
			overwriteExistingNames =
				new JCheckBox("Rename functions that already have non-default names", false);

			setLayout(ConfigureDatabaseLayout.wrappingBorderLayout());
			setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
			String marginLabel = "Minimum score margin:";
			int labelWidth = new JLabel(marginLabel).getPreferredSize().width + 12;
			JPanel ranking = optionGrid(labelWidth);
			addOption(ranking, 0, "Min binary tokens:", minBinaryTokens);
			addOption(ranking, 1, "Min match tokens:", minMatchTokens);
			addOption(ranking, 2, marginLabel, minMargin);

			JTextArea guide = wrappedNote(
				"Lowering the margin admits weaker matches, and the other filters narrow the list.");
			guide.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0));
			JPanel settings = optionGrid(labelWidth);
			addOption(settings, 0, "Match text filter:", matchFilter);
			addOption(settings, 1, "Candidate sources:", sourceMode);
			addOption(settings, 2, "Mutual top:", mutualFilter);
			addOption(settings, 3, "Overwrite names:", overwriteExistingNames);
			JPanel filters = new JPanel(ConfigureDatabaseLayout.wrappingBorderLayout());
			filters.add(ranking, BorderLayout.NORTH);
			filters.add(guide, BorderLayout.CENTER);
			filters.add(settings, BorderLayout.SOUTH);

			note = wrappedNote(directory.toAbsolutePath() +
				"\nYou choose which proposed names to apply in the review.");
			JPanel database = new JPanel(new BorderLayout(0, 4));
			database.setBorder(BorderFactory.createEmptyBorder(8, 0, 0, 0));
			JLabel databaseLabel = new JLabel("Database:");
			databaseLabel.setLabelFor(note);
			database.add(databaseLabel, BorderLayout.NORTH);
			database.add(note, BorderLayout.CENTER);
			JPanel content = new JPanel(ConfigureDatabaseLayout.wrappingBorderLayout());
			content.add(filters, BorderLayout.NORTH);
			content.add(database, BorderLayout.SOUTH);
			add(content, BorderLayout.NORTH);
		}

		private static JPanel optionGrid(int labelWidth) {
			GridBagLayout layout = new GridBagLayout();
			layout.columnWidths = new int[] { labelWidth, 0 };
			return new JPanel(layout);
		}

		private static JTextArea wrappedNote(String text) {
			JTextArea area = new JTextArea(text);
			area.setEditable(false);
			area.setOpaque(false);
			area.setLineWrap(true);
			area.setWrapStyleWord(true);
			return area;
		}

		private static void addOption(JPanel filters, int row, String text, JComponent control) {
			GridBagConstraints constraints = new GridBagConstraints();
			constraints.gridx = 0;
			constraints.gridy = row;
			constraints.anchor = GridBagConstraints.LINE_START;
			constraints.insets = new Insets(0, 0, 6, 12);
			JLabel label = new JLabel(text);
			label.setLabelFor(control);
			filters.add(label, constraints);

			constraints.gridx = 1;
			constraints.weightx = 1;
			constraints.fill = GridBagConstraints.HORIZONTAL;
			constraints.insets = new Insets(0, 0, 6, 0);
			filters.add(control, constraints);
		}
	}

	EmbeddingDatabaseConfig getSavedConfig() {
		Path directory = getConfiguredDirectory();
		if (directory == null) {
			return null;
		}
		String serverAddress = preferences.get("serverAddress", DEFAULT_SERVER_ADDRESS);
		String modelId = preferences.get("modelId", "");
		int dimension = preferences.getInt("dimension", DEFAULT_DIMENSION);
		return new EmbeddingDatabaseConfig(directory, serverAddress, modelId, dimension);
	}

	private Path getConfiguredDirectory() {
		String path = preferences.get("databaseDirectory", "");
		if (path.isBlank()) {
			return null;
		}
		return Path.of(path);
	}

	private void saveConfig(EmbeddingDatabaseConfig config) {
		String server = config.serverAddress();
		String remote = BuiltinAddress.isBuiltin(server) ? preferences.get("serverAddress", "") : server;
		if (!remote.isBlank() && !BuiltinAddress.isBuiltin(remote)) {
			preferences.put(LAST_REMOTE_SERVER_KEY, remote);
		}
		preferences.put("databaseDirectory", config.directory().toAbsolutePath().toString());
		preferences.put("serverAddress", server);
		preferences.put("modelId", config.modelId());
		preferences.putInt("dimension", config.dimension());
		rememberDatabaseDirectory(config.directory());
	}

	static String remoteServerSuggestion(String active, String previous, String project) {
		if (!BuiltinAddress.isBuiltin(active)) {
			return active;
		}
		if (!previous.isBlank() && !BuiltinAddress.isBuiltin(previous)) {
			return previous;
		}
		return project.isBlank() || BuiltinAddress.isBuiltin(project) ? DEFAULT_SERVER_ADDRESS : project;
	}

	private List<String> recentDatabaseDirectories(Path currentDirectory) {
		LinkedHashSet<String> directories = new LinkedHashSet<>();
		if (currentDirectory != null) {
			directories.add(currentDirectory.toAbsolutePath().toString());
		}
		String stored = preferences.get(RECENT_DATABASE_DIRECTORIES_KEY, "");
		for (String entry : stored.split("\\n")) {
			String trimmed = entry.trim();
			if (!trimmed.isBlank()) {
				directories.add(trimmed);
			}
		}
		return new ArrayList<>(directories);
	}

	void showBuiltinEngine(Component parent) {
		BuiltinEngineDialog.showDialog(parent, () -> {
			var directories = recentDatabaseDirectories(null);
			String active = preferences.get("databaseDirectory", "");
			if (!active.isBlank()) {
				directories.addFirst(active);
			}
			return new BuiltinEngineDialog.DatabaseSources(directories, projectDefaultSpecPath());
		});
	}

	private void rememberDatabaseDirectory(Path directory) {
		LinkedHashSet<String> directories = new LinkedHashSet<>();
		directories.add(directory.toAbsolutePath().toString());
		directories.addAll(recentDatabaseDirectories(null));
		String joined = directories.stream()
				.limit(MAX_RECENT_DATABASE_DIRECTORIES)
				.reduce((left, right) -> left + "\n" + right)
				.orElse("");
		preferences.put(RECENT_DATABASE_DIRECTORIES_KEY, joined);
	}

	ModelServerEmbeddingProvider createEmbeddingProvider(EmbeddingDatabaseConfig config)
			throws IOException, InterruptedException {
		return ModelServerEmbeddingProvider.fromConfig(config);
	}

	Map<StoredFunctionPreviewKey, StoredFunctionPreview> computeTopMatchPreviewCache(
			List<StoredFunctionPreview> previews, StoredFunctionTopMatchResolver resolver,
			boolean canLimitToCurrentProgram, String currentProgramExecutableMd5,
			TaskMonitor monitor) throws IOException, CancelledException {
			Map<StoredFunctionPreviewKey, TopMatchPreviewWork> work = new LinkedHashMap<>();
			StoredFunctionSearchScope currentProgramScope = canLimitToCurrentProgram ?
				StoredFunctionSearchScope.currentProgramPseudoC(currentProgramExecutableMd5) :
				StoredFunctionSearchScope.all();
			StoredFunctionSearchScope nonCurrentScope = canLimitToCurrentProgram ?
				StoredFunctionSearchScope.allExceptCurrentProgramPseudoC(currentProgramExecutableMd5) :
				StoredFunctionSearchScope.all();
			StoredFunctionSearchSpec currentProgramSpec =
				new StoredFunctionSearchSpec("Current program pseudo-C", currentProgramScope, null,
					currentProgramScope.cacheKey());
			StoredFunctionSearchSpec nonCurrentSpec =
				new StoredFunctionSearchSpec("All non-current records", nonCurrentScope, null,
					nonCurrentScope.cacheKey());
			StoredFunctionSearchSpec allRecordsSpec = StoredFunctionSearchSpec.allRecords();
			boolean hasCurrentProgramPseudoC = canLimitToCurrentProgram && previews.stream()
					.anyMatch(preview -> currentProgramScope.matches(preview.function()));
			for (StoredFunctionPreview preview : previews) {
				BsimLikeFunction function = preview.function();
				if (!hasCurrentProgramPseudoC) {
					addTopMatchPreviewWork(work, function, allRecordsSpec);
					continue;
				}
				if (hasCurrentProgramPseudoC && currentProgramScope.matches(function)) {
					addTopMatchPreviewWork(work, function, nonCurrentSpec);
				}
				if (hasCurrentProgramPseudoC && !currentProgramScope.matches(function)) {
					addTopMatchPreviewWork(work, function, currentProgramSpec);
					addTopMatchPreviewWork(work, function, allRecordsSpec);
				}
			}

		Map<StoredFunctionPreviewKey, StoredFunctionPreview> cache = new HashMap<>();
		monitor.initialize(work.size());
		ProgressEstimate eta = ProgressEstimate.start(work.size());
		for (TopMatchPreviewWork item : work.values()) {
			monitor.checkCancelled();
			eta.setMessage(monitor, "Computing top match for " + item.function().functionName());
			cache.put(item.key(),
				resolver.resolve(item.function(), item.matchSpec().scope(),
					item.matchSpec().postFilter()));
			eta.increment(monitor);
		}
		return cache;
	}

	private static void addTopMatchPreviewWork(Map<StoredFunctionPreviewKey, TopMatchPreviewWork> work,
			BsimLikeFunction function, StoredFunctionSearchSpec matchSpec) {
		StoredFunctionPreviewKey key =
			new StoredFunctionPreviewKey(function.stableId(), matchSpec.cacheKey());
		work.putIfAbsent(key, new TopMatchPreviewWork(key, function, matchSpec));
	}

	private record TopMatchPreviewWork(
		StoredFunctionPreviewKey key,
		BsimLikeFunction function,
		StoredFunctionSearchSpec matchSpec) {
	}

	private List<Function> getSelectedFunctions() {
		return getSelectedFunctions(currentProgram, currentSelection, currentLocation);
	}

	private List<Function> getSelectedFunctions(ListingActionContext context) {
		return getSelectedFunctions(context.getProgram(), context.getSelection(), context.getLocation());
	}

	private List<Function> getSelectedFunctions(Program program, ProgramSelection selection,
			ProgramLocation location) {
		if (program == null) {
			return List.of();
		}
		LinkedHashSet<Function> functions = new LinkedHashSet<>();
		FunctionManager functionManager = program.getFunctionManager();
		if (selection != null && !selection.isEmpty()) {
			FunctionIterator iterator = functionManager.getFunctionsNoStubs(selection, true);
			while (iterator.hasNext()) {
				functions.add(iterator.next());
			}
		}
		if (functions.isEmpty() && location != null && location.getAddress() != null) {
			Function function = functionManager.getFunctionContaining(location.getAddress());
			if (function != null) {
				functions.add(function);
			}
		}
		return new ArrayList<>(functions);
	}

	private boolean canSearchFunctionsInListing(ListingActionContext context) {
		return !getSelectedFunctions(context).isEmpty();
	}

	private boolean isDecompilerOnFunction(DecompilerActionContext context) {
		if (context.isDecompiling()) {
			return false;
		}
		ClangToken token = context.getTokenAtCursor();
		if (token instanceof ClangFuncNameToken) {
			return true;
		}
		return context.getFunction() != null;
	}

	private List<Function> getFunctions(DecompilerActionContext context) {
		ClangToken token = context.getTokenAtCursor();
		Program program = context.getProgram();
		if (program == null) {
			return List.of();
		}
		if (token instanceof ClangFuncNameToken funcToken) {
			PcodeOp op = funcToken.getPcodeOp();
			Address address = context.getAddress();
			if (op != null && op.getOpcode() == PcodeOp.CALL) {
				address = op.getInput(0).getAddress();
			}
			Function function = program.getFunctionManager().getFunctionContaining(address);
			if (function != null) {
				return List.of(function);
			}
		}
		Function function = context.getFunction();
		return function == null ? List.of() : List.of(function);
	}

	@Override
	protected boolean canCloseDomainObject(DomainObject dObj) {
		Task task = currentTask;
		if (task == null) {
			return true;
		}
		return !(dObj instanceof Program program) || program != currentProgram;
	}

	@Override
	protected void programClosed(Program program) {
		List<EmbeddingBSimResultsProvider> copy = new ArrayList<>(providers);
		for (EmbeddingBSimResultsProvider provider : copy) {
			if (provider.getProgram() == program) {
				provider.closeComponent();
			}
		}
		SourceMatchUndoBatch batch = lastSourceMatchUndo;
		if (batch != null && batch.program() == program) {
			lastSourceMatchUndo = null;
		}
		clearHoverMatchCache();
	}

	@Override
	public void dispose() {
		for (EmbeddingBSimResultsProvider provider : new ArrayList<>(providers)) {
			provider.closeComponent();
		}
		hoverService.dispose();
		if (mcpOptions != null) {
			mcpOptions.dispose();
		}
		// Deliberately not shutting down EbsimMcpManager here: it is a process-wide singleton
		// that outlives any single tool/window, and its own JVM shutdown hook owns teardown.
		super.dispose();
	}

	public void providerClosed(EmbeddingBSimResultsProvider provider) {
		providers.remove(provider);
	}

	EmbeddingDataSource askForDataSourceToRemove(List<EmbeddingDataSource> sources) {
		JList<EmbeddingDataSource> list =
			new JList<>(sources.toArray(new EmbeddingDataSource[0]));
		list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
		list.setVisibleRowCount(Math.min(12, sources.size()));
		if (!sources.isEmpty()) {
			list.setSelectedIndex(0);
		}
		JScrollPane scrollPane = new JScrollPane(list);
		scrollPane.setPreferredSize(new java.awt.Dimension(640, 260));
		int result = JOptionPane.showConfirmDialog(tool.getToolFrame(), scrollPane,
			"Remove Embedding Data Source", JOptionPane.OK_CANCEL_OPTION,
			JOptionPane.PLAIN_MESSAGE);
		if (result != JOptionPane.OK_OPTION) {
			return null;
		}
		return list.getSelectedValue();
	}

	boolean confirmRemoveDataSource(EmbeddingDataSource source) {
		int result = JOptionPane.showConfirmDialog(tool.getToolFrame(),
			"Remove this data source from the embedding database?\n\n" +
				source.detailText() +
				"\n\nThis rewrites the persistent function store and rebuilds search cache on next use.",
			"Confirm Embedding Data Source Removal", JOptionPane.YES_NO_OPTION,
			JOptionPane.WARNING_MESSAGE);
		return result == JOptionPane.YES_OPTION;
	}

	List<SourceMatchRename> chooseSourceMatchRenames(List<SourceMatchRename> renames,
			SourceMatchRenameSummary summary, SourceMatchNameOptions options) {
		SourceMatchRenameTableModel model = new SourceMatchRenameTableModel(renames);
		JTable table = new JTable(model) {
			@Override
			public String getToolTipText(java.awt.event.MouseEvent event) {
				int row = rowAtPoint(event.getPoint());
				int column = columnAtPoint(event.getPoint());
				if (row >= 0 && column >= 0 &&
					convertColumnIndexToModel(column) == SourceMatchRenameTableModel.AFFECTED_THUNKS) {
					return model.affectedThunksTooltip(convertRowIndexToModel(row));
				}
				return super.getToolTipText(event);
			}
		};
		table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
		table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
		int[] widths = { 54, 112, 164, 190, 235, 84, 78, 84, 120, 180, 160, 280 };
		for (int column = 0; column < widths.length; column++) {
			table.getColumnModel().getColumn(column).setPreferredWidth(widths[column]);
		}

		JTextPane currentBody = renameReviewTextPane();
		JTextPane sourceBody = renameReviewTextPane();
		JLabel runnerUp = new JLabel();
		table.getSelectionModel().addListSelectionListener(event -> {
			if (!event.getValueIsAdjusting()) {
				int row = table.getSelectedRow();
				if (row >= 0) {
					SourceMatchRename rename = model.renameAt(row);
					renderRenameReviewBodies(rename, currentBody, sourceBody);
					var alternative = rename.runnerUp();
					String detail = alternative == null ? "" : String.format(Locale.ROOT,
						"Runner-up  %.6f  %s  %s", alternative.similarity(),
						alternative.function().functionName(),
						StoredMatchNameService.storedMatchLocation(alternative.function()));
					runnerUp.setText(detail);
					runnerUp.setToolTipText(detail.isEmpty() ? null : detail);
					runnerUp.setVisible(!detail.isEmpty());
				}
			}
		});
		runnerUp.setVisible(false);
		if (!renames.isEmpty()) {
			table.setRowSelectionInterval(0, 0);
		}

		JButton clearAll = new JButton("Clear all");
		clearAll.addActionListener(event -> clearReviewedRenames(table, model));
		JLabel selectionCount = new JLabel();
		JPanel actions = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT, 6, 0));
		actions.add(clearAll);
		actions.add(selectionCount);
		JLabel selectionWarning = new JLabel();
		JPanel reviewControls = new JPanel(new BorderLayout(0, 4));
		reviewControls.add(actions, BorderLayout.NORTH);
		reviewControls.add(selectionWarning, BorderLayout.SOUTH);

		JTextArea summaryText = new JTextArea(sourceMatchRenameSummaryText(renames.size(),
			summary, options));
		summaryText.setEditable(false);
		summaryText.setOpaque(false);
		summaryText.setLineWrap(true);
		summaryText.setWrapStyleWord(true);

		JScrollPane tableScroll = new JScrollPane(table);
		tableScroll.setPreferredSize(new Dimension(1120, 240));
		JPanel storedPreview = new JPanel(new BorderLayout());
		storedPreview.add(labeledScrollPane("Stored match", sourceBody), BorderLayout.CENTER);
		storedPreview.add(runnerUp, BorderLayout.SOUTH);
		JSplitPane bodySplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
			labeledScrollPane("Current pseudo-C", currentBody), storedPreview);
		bodySplit.setResizeWeight(0.5);
		bodySplit.setPreferredSize(new Dimension(1120, 360));
		JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, bodySplit);
		split.setResizeWeight(0.42);

		JPanel top = new JPanel(new BorderLayout(6, 6));
		top.add(summaryText, BorderLayout.CENTER);
		top.add(reviewControls, BorderLayout.SOUTH);

		JPanel panel = new JPanel(new BorderLayout(8, 8));
		panel.setBorder(BorderFactory.createEmptyBorder(12, 12, 8, 12));
		panel.add(top, BorderLayout.NORTH);
		panel.add(split, BorderLayout.CENTER);
		panel.setPreferredSize(new Dimension(1160, 700));

		boolean[] accepted = new boolean[1];
		JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(tool.getToolFrame()),
			"Review Stored Match Names", java.awt.Dialog.ModalityType.APPLICATION_MODAL);
		JButton okButton = new JButton("Apply selected names");
		JButton cancelButton = new JButton("Cancel");
		Runnable updateSelection = () -> {
			int selected = model.selectedCount();
			selectionCount.setText(selected + " of " + renames.size() + " selected");
			String warning = model.selectionWarning();
			selectionWarning.setText(warning);
			selectionWarning.setVisible(!warning.isEmpty());
			okButton.setEnabled(selected > 0);
			clearAll.setEnabled(selected > 0);
		};
		model.addTableModelListener(event -> updateSelection.run());
		updateSelection.run();
		okButton.addActionListener(event -> {
			if (table.isEditing() && !table.getCellEditor().stopCellEditing()) {
				return;
			}
			if (model.selectedRenames().isEmpty()) {
				return;
			}
			accepted[0] = true;
			dialog.dispose();
		});
		cancelButton.addActionListener(event -> {
			cancelReviewEditor(table);
			dialog.dispose();
		});
		dialog.getRootPane().setDefaultButton(cancelButton);
		dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);

		JPanel buttons = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.RIGHT, 8, 0));
		buttons.setBorder(BorderFactory.createEmptyBorder(0, 12, 12, 12));
		buttons.add(okButton);
		buttons.add(cancelButton);

		JPanel content = new JPanel(new BorderLayout());
		content.add(panel, BorderLayout.CENTER);
		content.add(buttons, BorderLayout.SOUTH);
		dialog.setContentPane(content);
		registerReviewCancellation(dialog.getRootPane(), table, cancelButton);
		dialog.setMinimumSize(new Dimension(960, 640));
		dialog.setPreferredSize(new Dimension(1220, 790));
		dialog.pack();
		dialog.setLocationRelativeTo(tool.getToolFrame());
		storedMatchReviewDialog = dialog;
		try {
			dialog.setVisible(true);
		}
		finally {
			storedMatchReviewDialog = null;
		}
		return accepted[0] ? model.selectedRenames() : null;
	}

	static void clearReviewedRenames(JTable table, SourceMatchRenameTableModel model) {
		cancelReviewEditor(table);
		model.clearSelection();
	}

	private static void cancelReviewEditor(JTable table) {
		if (table.isEditing()) {
			table.getCellEditor().cancelCellEditing();
		}
	}

	static void registerReviewCancellation(JRootPane root, JTable table, JButton cancelButton) {
		KeyStroke escape = KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0);
		String actionKey = "cancelStoredMatchReview";
		Action cancel = new AbstractAction() {
			@Override
			public void actionPerformed(ActionEvent event) {
				cancelReviewEditor(table);
				cancelButton.doClick(0);
			}
		};
		root.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW).put(escape, actionKey);
		root.getActionMap().put(actionKey, cancel);
		// Ghidra checks the focus owner's action maps before Swing checks the root pane.
		bindFocusedReviewCancellation(root.getContentPane(), escape, actionKey, cancel);
	}

	private static void bindFocusedReviewCancellation(Component component, KeyStroke escape,
			String actionKey, Action cancel) {
		if (component instanceof JComponent swing) {
			swing.getInputMap(JComponent.WHEN_FOCUSED).put(escape, actionKey);
			swing.getActionMap().put(actionKey, cancel);
		}
		if (component instanceof JTable table &&
			table.getDefaultEditor(Boolean.class) instanceof DefaultCellEditor editor) {
			bindFocusedReviewCancellation(editor.getComponent(), escape, actionKey, cancel);
		}
		if (component instanceof Container container) {
			for (Component child : container.getComponents()) {
				bindFocusedReviewCancellation(child, escape, actionKey, cancel);
			}
		}
	}

	private String sourceMatchRenameSummaryText(int renameCount, SourceMatchRenameSummary summary,
				SourceMatchNameOptions options) {
			return "Review " + renameCount + " proposed stored-match renames. " +
				"Check each name you want to apply.\n" +
				"Scanned: " + summary.scannedFunctions() +
				"   Existing names skipped: " + summary.skippedExistingNames() +
				"   Binary-token skipped: " + summary.skippedBinaryTokens() +
				"   No allowed match: " + summary.skippedNoAllowedMatch() + "\n" +
				"Filters: min binary tokens " + options.minBinaryTokens() +
				", min match tokens " + options.minSourceTokens() +
				", min margin " + String.format(Locale.ROOT, "%.3f", options.minMargin()) +
				", match filter " +
				(options.sourceTextFilter().isBlank() ? "(none)" : options.sourceTextFilter()) +
				", candidate sources " + options.sourceMode() +
				", mutual top " + options.mutualFilter();
		}

	private static JTextPane renameReviewTextPane() {
		JTextPane pane = new JTextPane();
		pane.setEditable(false);
		pane.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
		return pane;
	}

	private static JComponent labeledScrollPane(String label, JTextPane pane) {
		JPanel panel = new JPanel(new BorderLayout(4, 4));
		panel.add(new JLabel(label), BorderLayout.NORTH);
		panel.add(new JScrollPane(pane), BorderLayout.CENTER);
		return panel;
	}

	private static void renderRenameReviewBodies(SourceMatchRename rename, JTextPane currentBody,
			JTextPane sourceBody) {
		String currentCode = rename.queryFunction().displayBody();
		String sourceCode = rename.sourceMatch().displayBody();
		try {
			var currentDocument = CodeDisplayStyler.codeDocument(currentCode);
			var sourceDocument = CodeDisplayStyler.codeDocument(sourceCode);
			CodeDisplayStyler.applySimilarRegionHighlights(currentDocument, 0, currentCode,
				sourceDocument, 0, sourceCode);
			currentBody.setDocument(currentDocument);
			sourceBody.setDocument(sourceDocument);
		}
		catch (BadLocationException e) {
			currentBody.setText(currentCode);
			sourceBody.setText(sourceCode);
		}
		currentBody.setCaretPosition(0);
		sourceBody.setCaretPosition(0);
	}

	private Optional<ConfirmedSourceMatchUndo> confirmUndoSourceMatchNames(Program program,
			SourceMatchUndoBatch batch) {
		StringBuilder builder = new StringBuilder();
		builder.append("Undo the last stored-match rename batch?\n\n")
				.append("Functions in batch: ").append(batch.undoRecords().size()).append("\n\n")
				.append("Only functions that are still named as the plugin left them will be ")
				.append("restored. Later manual renames will be skipped.\n\n");
		int previewCount = Math.min(20, batch.undoRecords().size());
		for (int i = 0; i < previewCount; i++) {
			SourceMatchUndo undo = batch.undoRecords().get(i);
			builder.append(undo.appliedName())
					.append(" -> ")
					.append(undo.oldName())
					.append('\n');
		}
		if (batch.undoRecords().size() > previewCount) {
			builder.append("... and ")
					.append(batch.undoRecords().size() - previewCount)
					.append(" more\n");
		}
		int result = JOptionPane.showConfirmDialog(tool.getToolFrame(), builder.toString(),
			"Confirm Stored Match Rename Undo", JOptionPane.YES_NO_OPTION,
			JOptionPane.WARNING_MESSAGE);
		if (!isAffirmativeUndoResponse(result)) {
			return Optional.empty();
		}
		return Optional.of(new ConfirmedSourceMatchUndo(program, batch));
	}

	static boolean isAffirmativeUndoResponse(int result) {
		return result == JOptionPane.YES_OPTION;
	}

	static LinkedHashMap<String, StoredFunctionSearchSpec> searchWindowSpecs(Program program) {
		LinkedHashMap<String, StoredFunctionSearchSpec> specs = new LinkedHashMap<>();
		specs.put("All records", StoredFunctionSearchSpec.allRecords());
		specs.put("Name sources", StoredFunctionSearchSpec.nameSources());
		specs.put("Source repos", StoredFunctionSearchSpec.sourceRepo());
		specs.put("Ghidra pseudo-C", StoredFunctionSearchSpec.pseudoC());
		if (program != null) {
			String md5 = FunctionPayloadExtractor.executableMd5(program);
			specs.put("Other binary pseudo-C", StoredFunctionSearchSpec.otherBinaryPseudoC(md5));
		}
		return specs;
	}

	static final class SourceMatchRenameTableModel extends DefaultTableModel {
		private static final int AFFECTED_THUNKS = 4;
		private static final Object[] COLUMNS = {
			"Apply", "Address", "Current Name", "New Name", "Affected Thunks", "Similarity",
			"Margin", "Mutual Top",
			"Match Origin", "Match Function", "Match Container", "Match Location"
		};

		private final List<SourceMatchRename> renames;
		private final BitSet checked = new BitSet();
		private String selectionWarning = "";

		SourceMatchRenameTableModel(List<SourceMatchRename> renames) {
			super(COLUMNS, 0);
			this.renames = List.copyOf(renames);
			for (SourceMatchRename rename : renames) {
				BsimLikeFunction source = rename.sourceMatch();
				addRow(new Object[] {
					Boolean.FALSE,
					rename.reviewedTarget().address().toString(),
					rename.reviewedTarget().oldName(),
					rename.newName(),
					String.join(", ", affectedThunkNames(rename)),
					String.format(Locale.ROOT, "%.6f", rename.similarity()),
					rename.runnerUp() == null ? "" : String.format(Locale.ROOT, "%.6f",
						rename.similarity() - rename.runnerUp().similarity()),
					rename.mutualStatus().label(),
					source.origin().displayName(),
					source.functionName(),
					StoredMatchNameService.storedMatchContainer(source),
					StoredMatchNameService.storedMatchLocation(source)
				});
			}
		}

		@Override
		public Class<?> getColumnClass(int columnIndex) {
			return columnIndex == 0 ? Boolean.class : String.class;
		}

		@Override
		public boolean isCellEditable(int row, int column) {
			return column == 0;
		}

		private SourceMatchRename renameAt(int row) {
			return renames.get(row);
		}

		private static List<String> affectedThunkNames(SourceMatchRename rename) {
			return rename.reviewedTarget().affectedThunks().stream()
					.map(thunk -> thunk.name() + " (" + thunk.address() + ")")
					.toList();
		}

		String affectedThunksTooltip(int row) {
			List<String> names = affectedThunkNames(renameAt(row));
			if (names.isEmpty()) {
				return null;
			}
			return "<html>" + names.stream().map(ghidra.util.HTMLUtilities::escapeHTML)
					.collect(java.util.stream.Collectors.joining("<br>")) + "</html>";
		}

		@Override
		public Object getValueAt(int row, int column) {
			return column == 0 ? checked.get(row) : super.getValueAt(row, column);
		}

		@Override
		public void setValueAt(Object value, int row, int column) {
			if (column == 0) {
				boolean selected = Boolean.TRUE.equals(value);
				selectionWarning = selected ? conflictingSelection(renameAt(row).reviewedTarget()) : "";
				if (selectionWarning.isEmpty()) {
					checked.set(row, selected);
				}
				fireTableCellUpdated(row, column);
			}
			else {
				super.setValueAt(value, row, column);
			}
		}

		private String conflictingSelection(SourceMatchRename.ReviewedTarget requested) {
			for (int row = checked.nextSetBit(0); row >= 0; row = checked.nextSetBit(row + 1)) {
				var selected = renameAt(row).reviewedTarget();
				if (follows(requested, selected) || follows(selected, requested)) {
					return "Uncheck " + selected.address() + " before checking " +
						requested.address() + ". The default thunk follows its target.";
				}
			}
			return "";
		}

		private static boolean follows(SourceMatchRename.ReviewedTarget thunk,
				SourceMatchRename.ReviewedTarget target) {
			return target.affectedThunks().stream().anyMatch(item -> item.symbolId() == thunk.symbolId());
		}

		String selectionWarning() {
			return selectionWarning;
		}

		int selectedCount() {
			return checked.cardinality();
		}

		void clearSelection() {
			if (!checked.isEmpty()) {
				checked.clear();
				selectionWarning = "";
				fireTableRowsUpdated(0, getRowCount() - 1);
			}
		}

		List<SourceMatchRename> selectedRenames() {
			return checked.stream().mapToObj(renames::get).toList();
		}
	}

	RenameApplyResult applyRenames(Program program, List<SourceMatchRename> renames,
			TaskMonitor monitor) throws CancelledException {
		int transaction = program.startTransaction("Apply Embedding Stored Match Names");
		boolean commit = false;
		int renamed = 0;
		int unchanged = 0;
		int failed = 0;
		List<SourceMatchUndo> undoRecords = new ArrayList<>();
		try {
			monitor.initialize(renames.size());
			ProgressEstimate eta = ProgressEstimate.start(renames.size());
			for (SourceMatchRename rename : renames) {
				monitor.checkCancelled();
				eta.setMessage(monitor, "Renaming " + rename.function().getName());
				Function function = rename.function();
				String oldName = function.getName();
				if (oldName.equals(rename.newName())) {
					unchanged++;
					eta.increment(monitor);
					continue;
				}
				try {
					Symbol symbol = function.getSymbol();
					SourceType oldSourceType =
						symbol == null ? SourceType.DEFAULT : symbol.getSource();
					String oldPlateComment =
						program.getListing().getComment(CommentType.PLATE,
							function.getEntryPoint());
					function.setName(rename.newName(), SourceType.USER_DEFINED);
					String appliedPlateComment =
						StoredMatchNameService.sourceMatchRenamePlateComment(oldName, rename.newName(),
							rename.sourceMatch(), rename.similarity(), rename.mutualStatus(),
							oldPlateComment);
					program.getListing().setComment(function.getEntryPoint(), CommentType.PLATE,
						appliedPlateComment);
					undoRecords.add(new SourceMatchUndo(function, oldName, oldSourceType,
						oldPlateComment, rename.newName(), appliedPlateComment));
					renamed++;
				}
				catch (DuplicateNameException | InvalidInputException e) {
					failed++;
				}
				eta.increment(monitor);
			}
			commit = true;
			return new RenameApplyResult(renamed, unchanged, failed, undoRecords);
		}
		finally {
			program.endTransaction(transaction, commit);
		}
	}

}
