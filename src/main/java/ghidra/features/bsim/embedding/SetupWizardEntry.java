package ghidra.features.bsim.embedding;

import java.awt.Component;
import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;

/** Routes interactive database actions and applies the guide's post-save choices on the EDT. */
final class SetupWizardEntry {
	private static final String SKIP_AUTOMATIC = "Skip automatic setup guide";
	private static final String RELEASE_PAGE = "Setup guide release page URL";
	private static final URI DEFAULT_RELEASE_PAGE =
		URI.create("https://github.com/MITRE-Identifier-Free-Code-Embedding/ebsim/releases");
	private static final Set<PluginTool> TOOLS_OFFERED_SETUP =
		Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

	private final PluginTool tool;
	private ToolOptions options;

	SetupWizardEntry(PluginTool tool) {
		this.tool = tool;
	}

	/**
	 * The tool's options, read on first use: the plugin is constructed before every tool has
	 * its options manager, so the constructor must not touch them.
	 */
	private ToolOptions options() {
		if (options == null) {
			options = tool.getOptions("Embedding BSim");
			options.registerOption(SKIP_AUTOMATIC, false, null,
				"Skip the automatic Embedding BSim setup guide on first use");
			options.registerOption(RELEASE_PAGE, DEFAULT_RELEASE_PAGE.toString(), null,
				"Release page to open when deployment recipes are unavailable locally");
		}
		return options;
	}

	boolean canOfferAutomatically() {
		return !options().getBoolean(SKIP_AUTOMATIC, false) && !TOOLS_OFFERED_SETUP.contains(tool);
	}

	void recordOptOut() {
		options().setBoolean(SKIP_AUTOMATIC, true);
	}

	URI releasePage() {
		try {
			URI uri = URI.create(options().getString(RELEASE_PAGE, DEFAULT_RELEASE_PAGE.toString()).strip());
			if (uri.getHost() != null &&
				("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))) {
				return uri;
			}
		}
		catch (IllegalArgumentException e) {
			// An invalid tool option leaves the release link at its default.
		}
		return DEFAULT_RELEASE_PAGE;
	}

	EmbeddingDatabaseConfig resolve(EmbeddingDatabaseConfig active,
			Supplier<EmbeddingDatabaseConfig> offerProjectDefault, Consumer<Runnable> openAutomatically,
			Supplier<EmbeddingDatabaseConfig> offerConfigure) {
		if (active != null && LocalEmbeddingBsimStore.isStore(active.directory())) {
			return active;
		}
		var projectDefault = offerProjectDefault.get();
		if (projectDefault != null) {
			return projectDefault;
		}
		if (canOfferAutomatically()) {
			openAutomatically.accept(() -> TOOLS_OFFERED_SETUP.add(tool));
			if (TOOLS_OFFERED_SETUP.contains(tool)) {
				return null;
			}
		}
		return offerConfigure.get();
	}

	SetupWizardDialog.Exit openGuide(Supplier<SetupWizardDialog.Exit> show) {
		var exit = show.get();
		if (exit == SetupWizardDialog.Exit.OPTED_OUT) {
			recordOptOut();
		}
		return exit;
	}

	@FunctionalInterface
	interface ProjectDefaultSave {
		boolean save(Component parent, EmbeddingDatabaseConfig config) throws IOException;
	}

	static final class FinishActions implements SetupWizardDialog.FinishHandler {
		private final Program originalProgram;
		private final Supplier<Program> currentProgram;
		private final BooleanSupplier busy;
		private final ProjectDefaultSave saveProjectDefault;
		private final Consumer<EmbeddingDatabaseConfig> activate;
		private final Runnable clearHover;
		private final BiConsumer<Program, EmbeddingDatabaseConfig> launchIngest;
		private EmbeddingDatabaseConfig queuedIngest;

		FinishActions(Program originalProgram, Supplier<Program> currentProgram,
				BooleanSupplier busy, ProjectDefaultSave saveProjectDefault,
				Consumer<EmbeddingDatabaseConfig> activate, Runnable clearHover,
				BiConsumer<Program, EmbeddingDatabaseConfig> launchIngest) {
			this.originalProgram = originalProgram;
			this.currentProgram = currentProgram;
			this.busy = busy;
			this.saveProjectDefault = saveProjectDefault;
			this.activate = activate;
			this.clearHover = clearHover;
			this.launchIngest = launchIngest;
		}

		@Override
		public String finish(Component parent, EmbeddingDatabaseConfig config, boolean projectDefault,
				boolean ingest) {
			var notes = new ArrayList<String>();
			if (projectDefault) {
				try {
					notes.add(saveProjectDefault.save(parent, config) ? "Project default saved." :
						"The original project is no longer open. Project default skipped.");
				}
				catch (IOException | RuntimeException e) {
					notes.add("Unable to save the project default.");
				}
			}
			activate.accept(config);
			clearHover.run();
			notes.add("Active database selected.");
			if (ingest) {
				String skipped = ingestSkipMessage();
				if (skipped != null) {
					notes.add(skipped);
				}
				else {
					queuedIngest = config;
					notes.add("Program ingest queued for when the setup guide closes.");
				}
			}
			return String.join("\n", notes);
		}

		void launchQueuedIngest(Consumer<String> reportSkipped) {
			var config = queuedIngest;
			queuedIngest = null;
			if (config == null) {
				return;
			}
			String skipped = ingestSkipMessage();
			if (skipped != null) {
				reportSkipped.accept(skipped);
			}
			else {
				launchIngest.accept(originalProgram, config);
			}
		}

		private String ingestSkipMessage() {
			if (originalProgram == null || originalProgram != currentProgram.get()) {
				return "Program ingest did not start. The original program is no longer active.";
			}
			if (busy.getAsBoolean()) {
				return "Program ingest did not start. An embedding BSim task is already running.";
			}
			return null;
		}
	}
}
