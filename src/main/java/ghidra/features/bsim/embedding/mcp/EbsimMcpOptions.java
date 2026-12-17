package ghidra.features.bsim.embedding.mcp;

import java.nio.file.Path;

import ghidra.framework.Application;
import ghidra.framework.options.Options;
import ghidra.framework.options.OptionsChangeListener;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.PluginTool;
import ghidra.util.HelpLocation;

/**
 * Registers the "EBSim MCP" Tool Options category, seeded from the current
 * on-disk {@link EbsimMcpConfig}, and keeps the global config file and the
 * running {@link EbsimMcpManager} in sync whenever the user edits those
 * options.
 */
public final class EbsimMcpOptions implements OptionsChangeListener {

	public static final String CATEGORY = "EBSim MCP";

	static final String OPTION_HOST = "Host";
	static final String OPTION_PORT = "Port";
	static final String OPTION_ENABLED = "Enabled";
	static final String OPTION_READ_ONLY = "Read Only";

	private static final String CONFIG_FILE_NAME = "ebsim-mcp.properties";

	private final ToolOptions options;
	private final EbsimMcpManager manager;
	private final Path configFile;

	/**
	 * Registers the options category on the given tool against the global
	 * EBSim MCP config file, seeding the options from whatever is already on
	 * disk (or defaults, if there is nothing there yet).
	 */
	public EbsimMcpOptions(PluginTool tool, EbsimMcpManager manager) {
		this(tool, manager, Application.getUserSettingsDirectory().toPath().resolve(CONFIG_FILE_NAME));
	}

	EbsimMcpOptions(PluginTool tool, EbsimMcpManager manager, Path configFile) {
		this.manager = manager;
		this.configFile = configFile;
		this.options = tool.getOptions(CATEGORY);
		EbsimMcpConfig fileConfig = EbsimMcpConfig.load(configFile);
		registerOptions(options, fileConfig);
		// registerOption only fills in the *default* the first time an option name is ever
		// seen for this tool; if this tool already has a persisted current value from an
		// earlier session, registration leaves that stale value untouched. Explicitly
		// overwrite the current values here so the displayed options reflect the file --
		// the actual source of truth -- rather than sticky, possibly-stale per-tool state.
		seedCurrentValues(options, fileConfig);
		options.addOptionsChangeListener(this);
		// The global properties file is the single source of truth for the server's active
		// config at startup, never Ghidra's per-tool Options state: a second tool, or an
		// external edit to the file, must not be shadowed by whatever this tool happened to
		// have persisted last session. Options are a GUI display/edit surface only. Reuse the
		// fileConfig already loaded above rather than reading the properties file again.
		applyFileConfigToManager(manager, fileConfig);
	}

	private void registerOptions(ToolOptions options, EbsimMcpConfig seed) {
		HelpLocation help = new HelpLocation(CATEGORY, CATEGORY);
		options.registerOption(OPTION_HOST, seed.host(), help,
			"Host the embedded EBSim MCP server binds to");
		options.registerOption(OPTION_PORT, seed.port(), help,
			"Port the embedded EBSim MCP server binds to");
		options.registerOption(OPTION_ENABLED, seed.enabled(), help,
			"Whether the embedded EBSim MCP server is enabled");
		options.registerOption(OPTION_READ_ONLY, seed.readOnly(), help,
			"Restrict the embedded EBSim MCP server to read-only tools");
	}

	@Override
	public void optionsChanged(ToolOptions changed, String optionName, Object oldValue, Object newValue) {
		EbsimMcpConfig newConfig = toConfig(changed);
		newConfig.save(configFile);
		manager.applyConfig(newConfig);
		if (newConfig.enabled() && !manager.isRunning()) {
			manager.ensureStarted();
		}
	}

	/**
	 * Removes the options-changed listener registered by the constructor. Ghidra's
	 * {@link ToolOptions} for a category live as long as the owning {@link PluginTool}, well
	 * past any single plugin instance's lifetime, so {@code EmbeddingBSimPlugin.dispose()}
	 * calls this to stop a disposed plugin's listener from continuing to react to option
	 * changes.
	 */
	public void dispose() {
		options.removeOptionsChangeListener(this);
	}

	/**
	 * Overwrites this tool's *current* option values with the given config, so the displayed
	 * options reflect the file even when a stale per-tool value was already persisted.
	 * Package-visible and pure w.r.t. {@link Options}, so it can be unit-tested against a
	 * standalone {@link ToolOptions} instance without a live plugin/tool.
	 */
	static void seedCurrentValues(Options options, EbsimMcpConfig fileConfig) {
		options.setString(OPTION_HOST, fileConfig.host());
		options.setInt(OPTION_PORT, fileConfig.port());
		options.setBoolean(OPTION_ENABLED, fileConfig.enabled());
		options.setBoolean(OPTION_READ_ONLY, fileConfig.readOnly());
	}

	/**
	 * Loads the config file and applies it to the manager, unconditionally. This is the only
	 * path by which the manager's active config is set at startup; it deliberately never
	 * consults Ghidra Options, so a stale per-tool value (or a second tool, or an external
	 * edit to the file) can never shadow what is actually on disk. Package-visible so it can
	 * be unit-tested without a live {@link PluginTool}.
	 */
	static void applyFileConfigToManager(EbsimMcpManager manager, Path configFile) {
		applyFileConfigToManager(manager, EbsimMcpConfig.load(configFile));
	}

	/**
	 * Applies an already-loaded config to the manager, unconditionally. Package-visible so the
	 * constructor can reuse the {@link EbsimMcpConfig} it already loaded from disk rather than
	 * reading the properties file a second time.
	 */
	static void applyFileConfigToManager(EbsimMcpManager manager, EbsimMcpConfig fileConfig) {
		manager.applyConfig(fileConfig);
	}

	/**
	 * Pure translation from a Ghidra {@link Options} snapshot to an
	 * {@link EbsimMcpConfig}. Package-visible so it can be unit-tested against
	 * a standalone {@link ToolOptions} instance without a live plugin/tool.
	 */
	static EbsimMcpConfig toConfig(Options options) {
		// Belt-and-suspenders fallback only: registerOptions()/seedCurrentValues() above
		// always give all four options a non-null current value before this ever runs, so
		// EbsimMcpConfig.defaults() here should never actually be exercised in practice.
		EbsimMcpConfig defaults = EbsimMcpConfig.defaults();
		return new EbsimMcpConfig(
			options.getString(OPTION_HOST, defaults.host()),
			options.getInt(OPTION_PORT, defaults.port()),
			options.getBoolean(OPTION_ENABLED, defaults.enabled()),
			options.getBoolean(OPTION_READ_ONLY, defaults.readOnly()));
	}
}
