package ghidra.features.bsim.embedding;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.identity.IdentityTestSupport;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.PluginEvent;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginEventListener;
import ghidra.framework.plugintool.util.PluginPackage;
import ghidra.framework.plugintool.util.ServiceListener;
import ghidra.util.DefaultErrorLogger;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;

class SetupWizardEntryTest {
	@TempDir Path root;
	private final HeadlessTool tool = new HeadlessTool();
	private final ToolOptions options = tool.options;
	private final SetupWizardEntry entry = new SetupWizardEntry(tool);

	@Test
	void usesActiveDatabaseBeforeAnyFirstUseDialog() throws IOException {
		var active = store("active");
		assertSame(active, entry.resolve(active, () -> fail(), shown -> fail(), () -> fail()));
		assertTrue(entry.canOfferAutomatically());
	}

	@Test
	void offeredProjectDefaultPrecedesFirstUse() throws IOException {
		var projectDefault = store("project-default");
		var events = new ArrayList<String>();
		var resolved = entry.resolve(config("missing"), () -> {
			events.add("offer project default");
			events.add("save selection");
			return projectDefault;
		}, shown -> fail(), () -> fail());
		assertSame(projectDefault, resolved);
		assertEquals(List.of("offer project default", "save selection"), events);
		assertTrue(entry.canOfferAutomatically());
	}

	@Test
	void automaticGuideConsumesOnlyTheTriggeringAction() throws IOException {
		var selected = store("selected");
		var active = new AtomicReference<EmbeddingDatabaseConfig>();
		assertNull(entry.resolve(null, () -> null, shown -> {
			shown.run();
			active.set(selected);
		}, () -> fail()));
		assertSame(selected, entry.resolve(active.get(), () -> fail(), shown -> fail(), () -> fail()));
		assertSame(selected, entry.resolve(null, () -> null, shown -> fail(), () -> selected));
		assertFalse(options.getBoolean("Skip automatic setup guide", false));
	}

	@Test
	void closingAutomaticGuideConsumesOfferAcrossPluginRecreationInSameTool() throws Exception {
		var first = createPluginEntry(tool);
		assertNull(first.resolve(null, () -> null,
			shown -> first.openGuide(() -> {
				shown.run();
				return SetupWizardDialog.Exit.CLOSED;
			}), () -> fail()));
		assertFalse(options.getBoolean("Skip automatic setup guide", false));

		var recreated = createPluginEntry(tool);
		var selected = config("selected");
		assertSame(selected, recreated.resolve(null, () -> null,
			shown -> fail("The same tool already opened the automatic guide"), () -> selected));
		assertTrue(createPluginEntry(new HeadlessTool()).canOfferAutomatically());
	}

	@Test
	void pluginFixtureRestoresThePreviousLogger() throws Exception {
		ErrorLogger previous = currentErrorLogger();
		var warnings = new ArrayList<Object>();
		var capture = new DefaultErrorLogger() {
			@Override
			public void warn(Object originator, Object message) {
				warnings.add(message);
			}
		};
		Msg.setErrorLogger(capture);
		try {
			createPluginEntry(tool);
			assertSame(capture, currentErrorLogger());
			Msg.warn(this, "Logger test warning");
			assertEquals(List.of("Logger test warning"), warnings);
		}
		finally {
			Msg.setErrorLogger(previous);
		}
	}

	private static ErrorLogger currentErrorLogger() throws ReflectiveOperationException {
		// Ghidra exposes a setter but no getter for the process logger.
		var field = Msg.class.getDeclaredField("errorLogger");
		field.setAccessible(true);
		return (ErrorLogger) field.get(null);
	}

	@Test
	void closingManualGuideLeavesAutomaticOfferAvailable() {
		entry.openGuide(() -> SetupWizardDialog.Exit.CLOSED);
		assertFalse(options.getBoolean("Skip automatic setup guide", false));
		var autoOpens = new AtomicInteger();
		assertNull(entry.resolve(null, () -> null, shown -> {
			shown.run();
			autoOpens.incrementAndGet();
		}, () -> fail()));
		assertEquals(1, autoOpens.get());
	}

	@Test
	void constructionFailureLeavesTheAutomaticOfferAvailable() {
		assertThrows(IllegalStateException.class, () -> entry.resolve(null, () -> null,
			shown -> {
				throw new IllegalStateException("Before the dialog is shown");
			}, () -> fail()));
		assertNull(entry.resolve(null, () -> null, Runnable::run, () -> fail()));
	}

	@Test
	void failureAfterShowingTheDialogKeepsTheClaim() {
		assertThrows(IllegalStateException.class, () -> entry.resolve(null, () -> null, shown -> {
			shown.run();
			throw new IllegalStateException("After the dialog is shown");
		}, () -> fail()));
		var fallback = config("fallback");
		assertSame(fallback, entry.resolve(null, () -> null, shown -> fail(), () -> fallback));
	}

	@Test
	void explicitOptOutSurvivesRecreationButManualMenuStillOpens() {
		entry.openGuide(() -> SetupWizardDialog.Exit.OPTED_OUT);
		var manualOpens = new AtomicInteger();
		var reopened = new SetupWizardEntry(tool);
		assertFalse(reopened.canOfferAutomatically());
		var configureOffers = new AtomicInteger();
		assertNull(reopened.resolve(null, () -> null, shown -> fail(), () -> {
			configureOffers.incrementAndGet();
			return null;
		}));
		assertEquals(1, configureOffers.get());
		reopened.openGuide(() -> {
			manualOpens.incrementAndGet();
			return SetupWizardDialog.Exit.CLOSED;
		});
		assertEquals(1, manualOpens.get());
	}

	@Test
	void invalidReleasePageUsesTheDefault() {
		for (var invalid : List.of("", "not a URI", "/releases", "file:///private", "https:releases")) {
			options.setString("Setup guide release page URL", invalid);
			assertEquals(URI.create("https://github.com/MITRE-Identifier-Free-Code-Embedding/ebsim/releases"),
				entry.releasePage());
		}
		options.setString("Setup guide release page URL", "https://example.test/releases");
		assertEquals(URI.create("https://example.test/releases"), entry.releasePage());
	}

	@Test
	void projectDefaultFailureStillActivatesTheSavedDatabase() {
		var active = new AtomicReference<EmbeddingDatabaseConfig>();
		var cleared = new AtomicBoolean();
		var selected = config("selected");
		var effects = new SetupWizardEntry.FinishActions(null, () -> null, () -> false,
			(parent, c) -> {
				throw new IOException("private detail");
			}, active::set,
			() -> cleared.set(true), (p, c) -> fail());
		var note = effects.finish(null, selected, true, false);
		assertTrue(note.contains("Unable to save the project default"));
		assertFalse(note.contains("private detail"));
		assertSame(selected, active.get());
		assertTrue(cleared.get());
	}

	@Test
	void unavailableProjectDefaultStillActivatesTheSavedDatabase() {
		var active = new AtomicReference<EmbeddingDatabaseConfig>();
		var selected = config("selected");
		var effects = new SetupWizardEntry.FinishActions(null, () -> null, () -> false,
			(parent, c) -> false, active::set, () -> {}, (p, c) -> fail());
		assertTrue(effects.finish(null, selected, true, false)
			.contains("The original project is no longer open"));
		assertSame(selected, active.get());
	}

	@Test
	void unexpectedProjectDefaultFailureStillActivatesTheSavedDatabase() {
		var active = new AtomicReference<EmbeddingDatabaseConfig>();
		var cleared = new AtomicBoolean();
		var selected = config("selected");
		var effects = new SetupWizardEntry.FinishActions(null, () -> null, () -> false,
			(parent, c) -> { throw new IllegalStateException("private detail"); }, active::set,
			() -> cleared.set(true), (p, c) -> fail());
		var note = effects.finish(null, selected, true, false);
		assertTrue(note.contains("Unable to save the project default"));
		assertFalse(note.contains("private detail"));
		assertSame(selected, active.get());
		assertTrue(cleared.get());
	}

	@Test
	void changedProgramSuppressesOptionalIngest() {
		var original = IdentityTestSupport.program(List.of());
		var other = IdentityTestSupport.program(List.of());
		var effects = new SetupWizardEntry.FinishActions(original, () -> other, () -> false,
			(parent, c) -> fail(), c -> {}, () -> {}, (p, c) -> fail());
		var note = effects.finish(null, config("selected"), false, true);
		assertTrue(note.contains("The original program is no longer active"));
		effects.launchQueuedIngest(reason -> fail(reason));
	}

	@Test
	void reportsProgramChangeWhenTheGuideCloses() {
		assertQueuedIngestSkipped(true, "The original program is no longer active");
	}

	@Test
	void reportsBusyToolWhenTheGuideCloses() {
		assertQueuedIngestSkipped(false, "An embedding BSim task is already running");
	}

	private void assertQueuedIngestSkipped(boolean switchProgram, String expectedReason) {
		var original = IdentityTestSupport.program(List.of());
		var current = new AtomicReference<>(original);
		var busy = new AtomicBoolean();
		var reports = new ArrayList<String>();
		var effects = new SetupWizardEntry.FinishActions(original, current::get, busy::get,
			(parent, c) -> fail(), c -> {}, () -> {}, (p, c) -> fail());
		assertTrue(effects.finish(null, config("selected"), false, true).contains("queued"));
		if (switchProgram) {
			current.set(IdentityTestSupport.program(List.of()));
		}
		else {
			busy.set(true);
		}
		effects.launchQueuedIngest(reports::add);
		assertEquals(1, reports.size());
		assertTrue(reports.getFirst().contains("Program ingest did not start"));
		assertTrue(reports.getFirst().contains(expectedReason));
		current.set(original);
		busy.set(false);
		effects.launchQueuedIngest(reason -> fail(reason));
	}

	private EmbeddingDatabaseConfig store(String name) throws IOException {
		var config = config(name);
		LocalEmbeddingBsimStore.create(config);
		return config;
	}

	private EmbeddingDatabaseConfig config(String name) {
		return new EmbeddingDatabaseConfig(root.resolve(name), "https://example.test/v1/models",
			"one", 4);
	}

	private static SetupWizardEntry createPluginEntry(PluginTool tool) throws Exception {
		ErrorLogger previous = currentErrorLogger();
		Msg.setErrorLogger(new DefaultErrorLogger() {
			@Override
			public void warn(Object originator, Object message) {
				// The headless fixture does not load the Ghidra Core plugin package.
				if (originator != PluginPackage.class ||
					!"Can't find plugin package for Ghidra Core! Creating stub...".equals(message)) {
					previous.warn(originator, message);
				}
			}
		});
		try {
			var plugin = new EmbeddingBSimSearchPlugin(tool);
			var field = EmbeddingBSimPlugin.class.getDeclaredField("setupWizard");
			field.setAccessible(true);
			return (SetupWizardEntry) field.get(plugin);
		}
		finally {
			Msg.setErrorLogger(previous);
		}
	}

	private static class HeadlessTool extends PluginTool {
		private final ToolOptions options = new ToolOptions("Embedding BSim");

		@Override
		public ToolOptions getOptions(String name) {
			return options;
		}

		@Override
		public void addServiceListener(ServiceListener listener) {
		}

		@Override
		public void addEventListener(Class<? extends PluginEvent> type, PluginEventListener listener) {
		}
	}
}
