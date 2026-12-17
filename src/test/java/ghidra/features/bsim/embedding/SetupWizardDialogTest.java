package ghidra.features.bsim.embedding;

import static ghidra.features.bsim.embedding.SetupWizardSession.Step.*;
import static org.junit.jupiter.api.Assertions.*;

import java.awt.Component;
import java.awt.Container;
import java.awt.Font;
import java.awt.Rectangle;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.OptionalInt;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import javax.swing.*;
import javax.swing.plaf.FontUIResource;
import javax.swing.text.BadLocationException;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.SetupWizardSession.Route;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.ProjectDefaultDatabaseSpec;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.VerifiedEngine;
import ghidra.features.bsim.embedding.engine.EngineConfig;
import ghidra.features.bsim.embedding.engine.EngineEndpoint;
import ghidra.features.bsim.embedding.engine.ManifestFile;
import ghidra.features.bsim.embedding.identity.DatabaseIdentity;
import ghidra.features.bsim.embedding.identity.DatabaseIdentityFile;
import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer;
import ghidra.features.bsim.embedding.identity.FingerprintManifest;
import ghidra.features.bsim.embedding.identity.FingerprintResult;
import ghidra.features.bsim.embedding.identity.IdentityTestSupport;
import ghidra.features.bsim.embedding.identity.InputRule;
import ghidra.features.bsim.embedding.identity.LegacyDatabaseFixture;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.features.bsim.embedding.ui.ApiKeyStore;
import ghidra.features.bsim.embedding.ui.MemoryPreferences;
import ghidra.features.bsim.embedding.ui.ServerConnectionPanel;
import ghidra.framework.OperatingSystem;
import ghidra.util.DefaultErrorLogger;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

class SetupWizardDialogTest {
	private static final URI RELEASE = URI.create("https://example.test/releases");
	@TempDir Path root;
	private final MemoryPreferences preferences = new MemoryPreferences();
	private final ApiKeyStore keys = new ApiKeyStore(preferences);
	private final AtomicInteger finishCalls = new AtomicInteger();

	@BeforeEach
	void installManifest() {
		IdentityTestSupport.useSyntheticManifest(root, 4);
	}

	@AfterEach
	void resetManifest() {
		IdentityTestSupport.reset();
	}

	@Test
	void builtinRequiresAUserCheckAndDownloadApproval() throws Exception {
		var launches = new AtomicInteger();
		var downloads = new AtomicInteger();
		var allow = new AtomicBoolean();
		var verified = verifiedBuiltin();
		var model = verified.endpoint().config().model();
		onEdt(() -> {
			var wizard = new SetupWizardDialog(keys, RELEASE, root, List.of(), false, false, false,
				(parent, config, project, ingest) -> fail("Finish was unexpected"), uri -> fail(),
				(parent, folder) -> new StartBuiltinEngineTask(null, (files, bytes) -> allow.get(),
					(consent, progress, cancelled) -> {
						launches.incrementAndGet();
						consent.confirm(List.of(model), model.size());
						downloads.incrementAndGet();
						return verified;
					}),
				(parent, task) -> task.run(new TaskMonitorAdapter(true)));
			select(wizard, Route.BUILTIN);
			assertEquals(0, launches.get());
			click(wizard, "next");
			click(wizard, "test");
			assertEquals(1, launches.get());
			assertEquals(0, downloads.get());
			assertFalse(field(wizard, "next", JButton.class).isEnabled());
			allow.set(true);
			click(wizard, "test");
			assertEquals(1, downloads.get());
			assertTrue(field(wizard, "checkStatus", JTextArea.class).getText()
				.contains("Identity: BUSTA-IFCE-Qwen3-0.6B"));
			assertTrue(field(wizard, "next", JButton.class).isEnabled());
			click(wizard, "next");
			assertEquals(DATABASE, wizard.step());
			return null;
		});
	}

	private VerifiedEngine verifiedBuiltin() throws Exception {
		return verifiedBuiltin(FingerprintResult.Verdict.PUBLISHED);
	}

	private VerifiedEngine verifiedBuiltin(FingerprintResult.Verdict verdict) throws Exception {
		var manifest = FingerprintManifest.shipped();
		var model = new ManifestFile("model.gguf", ManifestFile.Kind.MODEL, "gguf", "Q8_0", 1,
			"0".repeat(64), null, null, null, List.of());
		var endpoint = new EngineEndpoint(URI.create("http://127.0.0.1:1"), "test-key", "CPU",
			new EngineConfig("stub", null, model, 32768, 1), root.resolve("stub"), "test");
		return new VerifiedEngine(endpoint, manifest,
			new FingerprintResult(verdict, 1, "verified",
				OptionalInt.of(32768), manifest.vectors()), "");
	}

	@Test
	void unmatchedBuiltinFingerprintExplainsWhyNextIsDisabled() throws Exception {
		var verified = verifiedBuiltin(FingerprintResult.Verdict.DIFFERENT);
		Path log = verified.endpoint().runDir().resolve("launcher.log");
		Files.createDirectories(log.getParent());
		Files.writeString(log, "launcher output");
		onEdt(() -> {
			var wizard = new SetupWizardDialog(keys, RELEASE, root, List.of(), false, false, false,
				(parent, config, project, ingest) -> fail(), uri -> fail(),
				(parent, folder) -> new StartBuiltinEngineTask(null, (files, bytes) -> fail(),
					(consent, progress, cancelled) -> verified),
				(parent, task) -> task.run(new TaskMonitorAdapter(true)));
			select(wizard, Route.BUILTIN);
			click(wizard, "next");
			click(wizard, "test");
			assertEquals(CHECK, wizard.step());
			assertFalse(field(wizard, "next", JButton.class).isEnabled());
			assertTrue(field(wizard, "checkStatus", JTextArea.class).getText()
				.contains("requires a match to the published model"));
			assertTrue(field(wizard, "checkStatus", JTextArea.class).getText()
				.contains("Identity: a different model"));
			// The fingerprint reason and the launcher log stay visible for troubleshooting.
			String status = field(wizard, "checkStatus", JTextArea.class).getText();
			assertTrue(status.contains("\nverified\n"), status);
			assertTrue(status.contains("Launcher log: " + log), status);
			return null;
		});
	}

	@Test
	void failedBuiltinFingerprintDisplaysTheVerdictAndKeepsNextDisabled() throws Exception {
		var verified = verifiedBuiltin(FingerprintResult.Verdict.CHECK_FAILED);
		onEdt(() -> {
			var wizard = new SetupWizardDialog(keys, RELEASE, root, List.of(), false, false, false,
				(parent, config, project, ingest) -> fail(), uri -> fail(),
				(parent, folder) -> new StartBuiltinEngineTask(null, (files, bytes) -> fail(),
					(consent, progress, cancelled) -> verified),
				(parent, task) -> task.run(new TaskMonitorAdapter(true)));
			select(wizard, Route.BUILTIN);
			click(wizard, "next");
			click(wizard, "test");
			assertFalse(field(wizard, "next", JButton.class).isEnabled());
			assertTrue(field(wizard, "checkStatus", JTextArea.class).getText()
				.contains("Identity: not checked (verified)"));
			return null;
		});
	}

	@Test
	void selfHostedConnectShowsTheInstalledCommandAndCopyButton() throws Exception {
		onEdt(() -> {
			var dialog = wizard(root.resolve("unused"), uri -> fail());
			select(dialog, Route.SELF_HOSTED);
			String command = field(dialog, "serveCommand", JTextArea.class).getText();
			String wrapper = OperatingSystem.CURRENT_OPERATING_SYSTEM == OperatingSystem.WINDOWS
				? "serve-embedding-model.ps1" : "serve-embedding-model";
			assertTrue(command.contains(root.resolve("scripts").resolve(wrapper).toString()));
			assertTrue(command.contains(System.getProperty("java.home")));
			assertTrue(command.endsWith("--port auto --api-key generate"));
			var copy = field(dialog, "copyCommand", JButton.class);
			assertTrue(copy.isEnabled());
			assertEquals("Copy", copy.getText());
			return null;
		});
	}

	@Test
	void choosingTheRecentDatabaseFolderReplacesTheEntireEditedValue() throws Exception {
		Path recent = Files.createDirectory(root.resolve("recent"));
		onEdt(() -> {
			var dialog = wizard(recent, uri -> fail());
			var directory = field(dialog, "directory", JComboBox.class);
			var editor = (JTextField) directory.getEditor().getEditorComponent();
			editor.setText(root.resolve("other").toString());
			assertEquals(recent.toString(), directory.getSelectedItem());
			dialog.chooseDatabaseFolder(chooser -> {
				assertEquals(JFileChooser.DIRECTORIES_ONLY, chooser.getFileSelectionMode());
				chooser.setSelectedFile(recent.toFile());
				return JFileChooser.APPROVE_OPTION;
			});
			assertEquals(recent.toString(), editor.getText());
			return null;
		});
	}

	@Test
	void builtinConnectPassesTheChosenFolderToCheckAndEditsRequireACheck() throws Exception {
		var verified = verifiedBuiltin();
		var checkedFolder = new AtomicReference<Path>();
		Path localFolder = root.resolve("engine files");
		onEdt(() -> {
			var dialog = new SetupWizardDialog(keys, RELEASE, root, List.of(), false, false, false,
				(parent, config, project, ingest) -> fail(), uri -> fail(),
				(parent, folder) -> {
					checkedFolder.set(folder);
					return new StartBuiltinEngineTask(null, (files, bytes) -> fail(),
						(consent, progress, cancelled) -> verified);
				}, (parent, task) -> task.run(new TaskMonitorAdapter(true)));
			select(dialog, Route.BUILTIN);
			var folder = field(dialog, "engineFolder", JTextField.class);
			assertTrue(folder.isEditable());
			assertTrue(field(dialog, "browseEngineFolder", JButton.class).isEnabled());
			folder.setText(localFolder.toString());
			click(dialog, "next");
			click(dialog, "test");
			assertEquals(localFolder, checkedFolder.get());
			assertTrue(field(dialog, "next", JButton.class).isEnabled());
			folder.setText("");
			assertFalse(field(dialog, "next", JButton.class).isEnabled());
			click(dialog, "test");
			assertNull(checkedFolder.get());
			return null;
		});
	}

	@Test
	void selfHostedTestsTheEnteredServerAndShowsTheSavedResult() throws Exception {
		try (var server = publishedServer("one")) {
			Path directory = root.resolve("new-db");
			var wizard = onEdt(() -> {
				var dialog = wizard(directory, uri -> fail());
				select(dialog, Route.SELF_HOSTED);
				field(dialog, "server", JTextField.class).setText(server.address());
				click(dialog, "next");
				assertTrue(server.embeddingRequests().isEmpty());
				click(dialog, "test");
				return dialog;
			});
			await(() -> field(wizard, "next", JButton.class).isEnabled());
			onEdt(() -> {
				click(wizard, "next");
				assertEquals(DATABASE, wizard.step());
				assertFalse(field(wizard, "project", JCheckBox.class).isVisible());
				assertFalse(field(wizard, "project", JCheckBox.class).isEnabled());
				assertFalse(field(wizard, "ingest", JCheckBox.class).isVisible());
				assertFalse(field(wizard, "ingest", JCheckBox.class).isEnabled());
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.step() == DONE);
			assertFalse(Files.exists(directory));
			onEdt(() -> {
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.exit() == SetupWizardDialog.Exit.FINISHED);
			assertEquals("one", LocalEmbeddingBsimStore.readMetadata(directory).modelId());
			assertEquals(1, finishCalls.get());
			onEdt(() -> {
				var text = field(wizard, "summary", JTextArea.class).getText();
				assertTrue(text.contains(directory.toString()));
				assertTrue(text.contains("Active database selected."));
				assertTrue(text.contains("Search Functions With Embeddings..."));
				return null;
			});
		}
	}

	@Test
	void callbackFailureReportsTheSavedDatabaseWithoutClaimingReadiness() throws Exception {
		var errors = new ArrayList<String>();
		Msg.setErrorLogger(new DefaultErrorLogger() {
			@Override
			public void error(Object originator, Object message) {
				errors.add(message.toString());
			}
		});
		try (var server = publishedServer("one")) {
			Path directory = root.resolve("saved-before-callback-failure");
			var wizard = onEdt(() -> {
				var dialog = new SetupWizardDialog(keys, RELEASE, root, List.of(directory.toString()),
					true, true, false, (parent, config, project, ingest) -> {
						finishCalls.incrementAndGet();
						throw new IllegalStateException("Bearer private-callback-key",
							new IOException("private-callback-cause"));
					}, uri -> fail(), (parent, folder) -> fail(), (parent, task) -> fail());
				select(dialog, Route.PROVIDED);
				field(dialog, "server", JTextField.class).setText(server.address());
				click(dialog, "next");
				click(dialog, "test");
				return dialog;
			});
			await(() -> field(wizard, "next", JButton.class).isEnabled());
			onEdt(() -> {
				click(wizard, "next");
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.step() == DONE);
			onEdt(() -> {
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.exit() == SetupWizardDialog.Exit.FINISHED);
			assertEquals("one", LocalEmbeddingBsimStore.readMetadata(directory).modelId());
			assertEquals(1, finishCalls.get());
			onEdt(() -> {
				var contents = wizard.getComponent();
				assertFalse(containsLabel(contents, "Embedding BSim is ready"));
				var summary = field(wizard, "summary", JTextArea.class).getText();
				assertTrue(summary.contains(directory.toString()));
				assertTrue(summary.contains("Database configuration saved."));
				assertTrue(summary.contains("could not complete"));
				assertTrue(summary.contains("IllegalStateException"));
				assertFalse(summary.contains("Search Functions With Embeddings"));
				assertFalse(summary.contains("private-callback-key"));
				assertFalse(field(wizard, "next", JButton.class).isVisible());
				assertEquals(1, errors.size());
				assertTrue(errors.getFirst().contains(
					"Setup actions failed after the database was saved: java.lang.IllegalStateException"));
				assertFalse(errors.getFirst().contains("private-callback-key"));
				assertFalse(errors.getFirst().contains("private-callback-cause"));
				return null;
			});
		}
		finally {
			Msg.setErrorLogger(new DefaultErrorLogger());
		}
	}

	@Test
	void successActivatesThenQueuesIngestOnce() throws Exception {
		try (var server = publishedServer("one")) {
			Path directory = root.resolve("with-finish-options");
			Path spec = root.resolve("project-default.properties");
			var events = new ArrayList<String>();
			var initial = IdentityTestSupport.program(List.of());
			var active = new AtomicReference<EmbeddingDatabaseConfig>();
			var taskParent = new AtomicReference<Component>();
			var effects = new SetupWizardEntry.FinishActions(initial, () -> initial, () -> false,
				(parent, config) -> {
					taskParent.set(parent);
					assertTrue(LocalEmbeddingBsimStore.isStore(directory));
					events.add("save verified database");
					ProjectDefaultDatabaseSpec.fromConfig(spec, config).save();
					events.add("save project default");
					return true;
				}, config -> {
					active.set(config);
					events.add("activate");
				}, () -> events.add("clear hover"), (program, config) -> {
					assertSame(initial, program);
					assertSame(active.get(), config);
					events.add("launch ingest");
				});
			var wizard = previewWithFinishOptions(server, directory, effects);
			assertFalse(Files.exists(directory));
			assertFalse(Files.exists(spec));
			onEdt(() -> {
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.exit() == SetupWizardDialog.Exit.FINISHED);
			assertEquals(active.get(), ProjectDefaultDatabaseSpec.load(spec).toConfig());
			assertSame(wizard.getComponent(), taskParent.get());
			onEdt(() -> {
				assertEquals(List.of("save verified database", "save project default", "activate",
					"clear hover"), events);
				assertTrue(field(wizard, "summary", JTextArea.class).getText().contains("queued"));
				wizard.close();
				effects.launchQueuedIngest(reason -> fail(reason));
				effects.launchQueuedIngest(reason -> fail(reason));
				assertEquals(List.of("save verified database", "save project default", "activate",
					"clear hover", "launch ingest"), events);
				return null;
			});
		}
	}

	@Test
	void failedSaveDoesNotApplyFinishOptions() throws Exception {
		try (var server = publishedServer("one")) {
			Path directory = root.resolve("conflicting-database");
			var original = new EmbeddingDatabaseConfig(root.resolve("original"), server.address(),
				"one", 4);
			var active = new AtomicReference<>(original);
			var program = IdentityTestSupport.program(List.of());
			var effects = new SetupWizardEntry.FinishActions(program, () -> program, () -> false,
				(parent, config) -> fail("Project default write was unexpected"), active::set,
				() -> fail("Hover cache clear was unexpected"),
				(p, c) -> fail("Ingest was unexpected"));
			var wizard = previewWithFinishOptions(server, directory, effects);
			Files.createDirectory(directory);
			Files.writeString(directory.resolve("functions.tsv"), "existing rows\n");
			onEdt(() -> {
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.step() == DATABASE || wizard.step() == CHECK);
			onEdt(() -> {
				assertEquals(DATABASE, wizard.step());
				assertTrue(field(wizard, "databaseStatus", JTextArea.class).getText()
					.contains("Unable to save the database."));
				assertEquals(SetupWizardDialog.Exit.CLOSED, wizard.exit());
				assertSame(original, active.get());
				wizard.close();
				effects.launchQueuedIngest(reason -> fail(reason));
				return null;
			});
			assertFalse(LocalEmbeddingBsimStore.isStore(directory));
		}
	}

	@Test
	void failedWriteCanBeRetriedWithoutCheckingTheServerAgain() throws Exception {
		try (var server = publishedServer("one")) {
			Path directory = root.resolve("temporarily-blocked");
			var saved = new AtomicReference<EmbeddingDatabaseConfig>();
			var wizard = previewWithFinishOptions(server, directory, (parent, config, project, ingest) -> {
				saved.set(config);
				return "";
			});
			int requests = server.embeddingRequests().size();
			Files.createFile(directory);
			onEdt(() -> {
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.step() == DATABASE || wizard.step() == CHECK);
			Files.delete(directory);
			onEdt(() -> {
				assertEquals(DATABASE, wizard.step());
				assertNull(saved.get());
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.step() == DONE);
			onEdt(() -> {
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.exit() == SetupWizardDialog.Exit.FINISHED);
			assertEquals(directory, saved.get().directory());
			assertEquals(requests, server.embeddingRequests().size());
		}
	}

	@Test
	void finishWithChangedCredentialsRequiresAnotherCheck() throws Exception {
		try (var server = publishedServer("one")) {
			Path directory = root.resolve("stale-credentials");
			var wizard = previewWithFinishOptions(server, directory, (parent, config, project, ingest) -> fail());
			keys.useForSession(ModelServerEmbeddingProvider.normalizeModelsUri(server.address()), "new");
			onEdt(() -> {
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.step() == CHECK);
			onEdt(() -> {
				assertFalse(field(wizard, "next", JButton.class).isEnabled());
				assertTrue(field(wizard, "checkStatus", JTextArea.class).getText().contains("API key"));
				return null;
			});
			assertFalse(Files.exists(directory));
		}
	}

	@Test
	void existingDatabaseWithRefusedAddsWarnsBeforeFinishAndSkipsIngest() throws Exception {
		try (var server = publishedServer("one")) {
			Path directory = root.resolve("existing-database");
			LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(directory, server.address(),
				"one", 4));
			DatabaseIdentityFile.write(directory,
				DatabaseIdentity.published("another-model", InputRule.DEFAULT, 0.995, LocalDate.now()));
			var wizard = onEdt(() -> {
				var dialog = new SetupWizardDialog(keys, RELEASE, root, List.of(directory.toString()),
					false, true, false, (parent, config, project, ingest) -> {
						assertFalse(ingest);
						return "";
					}, uri -> fail(), (parent, folder) -> fail(), (parent, task) -> fail());
				select(dialog, Route.PROVIDED);
				field(dialog, "server", JTextField.class).setText(server.address());
				click(dialog, "next");
				click(dialog, "test");
				return dialog;
			});
			await(() -> field(wizard, "next", JButton.class).isEnabled());
			onEdt(() -> {
				click(wizard, "next");
				assertFalse(field(wizard, "ingest", JCheckBox.class).isVisible());
				click(wizard, "next");
				return null;
			});
			await(() -> field(wizard, "next", JButton.class).isEnabled());
			onEdt(() -> {
				assertEquals(DATABASE, wizard.step());
				assertFalse(field(wizard, "ingest", JCheckBox.class).isVisible());
				String warning = field(wizard, "databaseStatus", JTextArea.class).getText();
				assertTrue(warning.contains("another-model"), warning);
				assertTrue(warning.contains("Searching still works"), warning);
				click(wizard, "next");
				assertEquals(DONE, wizard.step());
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.exit() == SetupWizardDialog.Exit.FINISHED);
			onEdt(() -> {
				String done = field(wizard, "summary", JTextArea.class).getText();
				assertTrue(done.contains("Adding functions is refused"), done);
				assertTrue(done.contains("another-model"), done);
				return null;
			});
		}
	}

	@Test
	void existingLegacyDatabaseAwaitingConsentExplainsWhyIngestIsUnavailable() throws Exception {
		IdentityTestSupport.useSyntheticManifest(root, 8);
		try (var server = publishedServer("one")) {
			var differentVector = FingerprintManifest.shipped().vectors()[0];
			for (int i = 0; i < differentVector.length; i++) {
				differentVector[i] = -differentVector[i];
			}
			server.vectorFor(input -> differentVector);
			Path directory = scannedCleanLegacyDatabase();
			var wizard = onEdt(() -> {
				var dialog = new SetupWizardDialog(keys, RELEASE, root, List.of(directory.toString()),
					false, true, false, (parent, config, project, ingest) -> {
						assertFalse(ingest);
						finishCalls.incrementAndGet();
						return "";
					}, uri -> fail(), (parent, folder) -> fail(), (parent, task) -> fail());
				select(dialog, Route.PROVIDED);
				field(dialog, "server", JTextField.class).setText(server.address());
				click(dialog, "next");
				click(dialog, "test");
				return dialog;
			});
			await(() -> field(wizard, "next", JButton.class).isEnabled());
			onEdt(() -> {
				click(wizard, "next");
				click(wizard, "next");
				return null;
			});
			await(() -> field(wizard, "next", JButton.class).isEnabled());
			onEdt(() -> {
				assertEquals(DATABASE, wizard.step());
				String warning = field(wizard, "databaseStatus", JTextArea.class).getText();
				assertTrue(warning.contains("requires consent"), warning);
				click(wizard, "next");
				assertEquals(DONE, wizard.step());
				var ingest = field(wizard, "ingest", JCheckBox.class);
				assertFalse(ingest.isVisible());
				assertFalse(ingest.isEnabled());
				ingest.setSelected(true);
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.exit() == SetupWizardDialog.Exit.FINISHED);
			assertEquals(1, finishCalls.get());
			onEdt(() -> {
				String summary = field(wizard, "summary", JTextArea.class).getText();
				assertTrue(summary.contains("requires consent"), summary);
				assertTrue(summary.contains("Database configuration saved."), summary);
				return null;
			});
			assertEquals(DatabaseIdentity.Kind.LEGACY_CLEAN, DatabaseIdentityFile.read(directory).kind());
		}
	}

	@Test
	void existingLegacyDatabaseWithPublishedModelOffersIngest() throws Exception {
		IdentityTestSupport.useSyntheticManifest(root, 8);
		try (var server = publishedServer("one")) {
			Path directory = scannedCleanLegacyDatabase();
			var wizard = previewWithFinishOptions(server, directory, (parent, config, project, ingest) -> {
				assertTrue(ingest);
				finishCalls.incrementAndGet();
				return "";
			});
			onEdt(() -> {
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.exit() == SetupWizardDialog.Exit.FINISHED);
			assertEquals(1, finishCalls.get());
		}
	}

	private Path scannedCleanLegacyDatabase() throws Exception {
		Path directory = LegacyDatabaseFixture.clean(root.resolve("clean-legacy"));
		assertEquals(DatabaseIdentity.Kind.LEGACY_CLEAN,
			DatabaseIdentityFile.readScanning(directory, TaskMonitor.DUMMY).kind());
		return directory;
	}

	@Test
	void typedRelativeFolderIsResolvedAgainstTheUsersHome() throws Exception {
		try (var server = publishedServer("one")) {
			Path directory = root.resolve("absolute-database");
			Path typed = Path.of(System.getProperty("user.home")).toAbsolutePath().relativize(directory);
			var wizard = previewWithFinishOptions(server, typed, (parent, config, project, ingest) -> {
				assertEquals(directory, config.directory());
				return "";
			});
			onEdt(() -> {
				assertTrue(field(wizard, "summary", JTextArea.class).getText()
					.contains("Database folder: " + directory));
				click(wizard, "next");
				return null;
			});
			await(() -> wizard.exit() == SetupWizardDialog.Exit.FINISHED);
			assertTrue(LocalEmbeddingBsimStore.isStore(directory));
		}
	}

	private SetupWizardDialog previewWithFinishOptions(FakeEmbeddingServer server, Path directory,
			SetupWizardDialog.FinishHandler finish) throws Exception {
		var wizard = onEdt(() -> {
			var dialog = new SetupWizardDialog(keys, RELEASE, root, List.of(directory.toString()),
				true, true, false, finish, uri -> fail(), (parent, folder) -> fail(), (parent, task) -> fail());
			select(dialog, Route.PROVIDED);
			field(dialog, "server", JTextField.class).setText(server.address());
			click(dialog, "next");
			click(dialog, "test");
			return dialog;
		});
		await(() -> field(wizard, "next", JButton.class).isEnabled());
		onEdt(() -> {
			click(wizard, "next");
			field(wizard, "project", JCheckBox.class).setSelected(true);
			click(wizard, "next");
			return null;
		});
		await(() -> wizard.step() == DONE);
		onEdt(() -> {
			var ingest = field(wizard, "ingest", JCheckBox.class);
			assertTrue(ingest.isVisible());
			ingest.setSelected(true);
			return null;
		});
		return wizard;
	}

	private static boolean containsLabel(Component component, String text) {
		if (component instanceof JLabel label && text.equals(label.getText())) {
			return true;
		}
		if (component instanceof Container container) {
			for (Component child : container.getComponents()) {
				if (containsLabel(child, text)) {
					return true;
				}
			}
		}
		return false;
	}

	@Test
	void providedServerRequiresAChoiceAndRetestsWithTheDraftKey() throws Exception {
		try (var server = publishedServer("one", "two")) {
			var authenticated = new AtomicBoolean();
			server.embeddingsReply((auth, request) -> {
				authenticated.set("Bearer wizard-test-key".equals(auth));
				return null;
			});
			var wizard = onEdt(() -> {
				var dialog = wizard(root.resolve("unused"), uri -> fail());
				select(dialog, Route.PROVIDED);
				field(dialog, "server", JTextField.class).setText(server.address());
				var panel = field(dialog, "connection", ServerConnectionPanel.class);
				panel.syncKeyRows();
				child(panel, JTextField.class).setText("EBSIM_WIZARD_TEST_KEY_UNUSED");
				child(panel, JPasswordField.class).setText("wizard-test-key");
				click(dialog, "next");
				click(dialog, "test");
				return dialog;
			});
			await(() -> field(wizard, "test", JButton.class).isEnabled());
			onEdt(() -> {
				var model = child(field(wizard, "connection", ServerConnectionPanel.class),
					JComboBox.class);
				assertEquals(List.of("one", "two"), List.of(model.getItemAt(0), model.getItemAt(1)));
				assertFalse(field(wizard, "next", JButton.class).isEnabled());
				assertEquals("The server lists 2 models: choose one under Model, then select Test server.",
					field(wizard, "checkStatus", JTextArea.class).getText());
				model.setSelectedItem("two");
				click(wizard, "test");
				return null;
			});
			await(() -> field(wizard, "next", JButton.class).isEnabled());
			assertTrue(authenticated.get());
			assertTrue(server.embeddingRequests().stream().allMatch(r ->
				"two".equals(r.get("model").getAsString())));
		}
	}

	@Test
	void organizationOpensInstalledDocsAndKeepsTheSameConnectionForm() throws Exception {
		Path index = root.resolve("docs/deploy/README.md");
		Files.createDirectories(index.getParent());
		Files.writeString(index, "# Deployment");
		try (var server = publishedServer("one")) {
			var wizard = onEdt(() -> {
				var dialog = wizard(root.resolve("unused"), uri -> assertEquals(index.toUri(), uri));
				select(dialog, Route.ORGANIZATION);
				click(dialog, "recipes");
				var connection = field(dialog, "connection", ServerConnectionPanel.class);
				field(dialog, "server", JTextField.class).setText(server.address());
				click(dialog, "next");
				assertSame(connection, field(dialog, "connection", ServerConnectionPanel.class));
				click(dialog, "test");
				return dialog;
			});
			await(() -> field(wizard, "next", JButton.class).isEnabled());
			onEdt(() -> {
				click(wizard, "next");
				assertEquals(DATABASE, wizard.step());
				return null;
			});
		}
	}

	@Test
	void initialDialogSizeAccommodatesEveryRouteAndCard() throws Exception {
		var verified = verifiedBuiltin();
		for (int fontSize : new int[] { 0, 20 }) {
			var lookAndFeel = onEdt(() -> {
				var previous = UIManager.getLookAndFeel();
				UIManager.setLookAndFeel(UIManager.getCrossPlatformLookAndFeelClassName());
				if (fontSize > 0) {
					var defaults = UIManager.getLookAndFeelDefaults();
					for (var key : List.copyOf(defaults.keySet())) {
						if (defaults.get(key) instanceof Font font) {
							defaults.put(key, new FontUIResource(font.deriveFont((float) fontSize)));
						}
					}
				}
				return previous;
			});
			try (var server = publishedServer("one")) {
				for (Route route : List.of(Route.ORGANIZATION, Route.BUILTIN, Route.SELF_HOSTED,
						Route.PROVIDED)) {
					var wizard = onEdt(() -> {
						var release = URI.create("https://example.test/" + "deployment/".repeat(120));
						var dialog = new SetupWizardDialog(keys, release, root,
							List.of(root.resolve("layout-db").toString()), true, true, true,
							(parent, config, project, ingest) -> fail(), uri -> {
								throw new UnsupportedOperationException();
							}, (parent, folder) -> new StartBuiltinEngineTask(null, (files, bytes) -> true,
								(consent, progress, cancelled) -> verified),
							(parent, task) -> task.run(new TaskMonitorAdapter(true)));
						var contents = dialog.getComponent();
						contents.setSize(contents.getPreferredSize());
						assertCardFits(dialog, route, fontSize);
						select(dialog, route);
						assertCardFits(dialog, route, fontSize);
						if (route != Route.BUILTIN) {
							var address = field(dialog, "server", JTextField.class);
							var connection = field(dialog, "connection", ServerConnectionPanel.class);
							address.setText("https://" + "a".repeat(63) + "." + "b".repeat(63) +
								"." + "c".repeat(63) + "." + "d".repeat(61));
							connection.syncKeyRows();
							child(connection, JPasswordField.class).setText("fixture-key");
							address.setText(server.address());
							connection.syncKeyRows();
						}
						if (route == Route.ORGANIZATION) {
							click(dialog, "recipes");
							assertTrue(field(dialog, "directions", JTextArea.class).getText()
								.contains(release.toString()));
						}
						assertCardFits(dialog, route, fontSize);
						click(dialog, "next");
						assertEquals(CHECK, dialog.step());
						assertCardFits(dialog, route, fontSize);
						if (route == Route.ORGANIZATION) {
							assertManualLinkCanScroll(dialog);
						}
						click(dialog, "test");
						return dialog;
					});
					await(() -> field(wizard, "next", JButton.class).isEnabled());
					onEdt(() -> {
						assertCardFits(wizard, route, fontSize);
						click(wizard, "next");
						assertEquals(DATABASE, wizard.step());
						assertCardFits(wizard, route, fontSize);
						click(wizard, "next");
						return null;
					});
					await(() -> wizard.step() == DONE);
					onEdt(() -> {
						assertCardFits(wizard, route, fontSize);
						wizard.close();
						return null;
					});
				}
			}
			finally {
				onEdt(() -> {
					UIManager.setLookAndFeel(lookAndFeel);
					return null;
				});
			}
		}
	}

	private static void assertCardFits(SetupWizardDialog wizard, Route route, int fontSize) {
		var contents = wizard.getComponent();
		for (int pass = 0; pass < 2; pass++) {
			layoutTree(contents);
		}
		try {
			assertVisibleBounds(contents);
			if (wizard.step() == CHECK) {
				var test = field(wizard, "test", JButton.class);
				assertEquals(new Rectangle(test.getSize()), test.getVisibleRect(),
					"The Check button must be fully visible");
				var status = field(wizard, "checkStatus", JTextArea.class);
				assertTrue(status.getParent().getHeight() >=
					status.getPreferredScrollableViewportSize().height, "The Check status must fit");
			}
		}
		catch (AssertionError e) {
			throw new AssertionError(route + " " + wizard.step() + " font=" + fontSize, e);
		}
	}

	private static void assertManualLinkCanScroll(SetupWizardDialog wizard) {
		var directions = field(wizard, "directions", JTextArea.class);
		var viewport = (JViewport) SwingUtilities.getAncestorOfClass(JViewport.class, directions);
		assertNotNull(viewport);
		int lineHeight = directions.getFontMetrics(directions.getFont()).getHeight();
		var lastLine = new Rectangle(0, directions.getHeight() - lineHeight,
			directions.getWidth(), lineHeight);
		assertFalse(directions.getVisibleRect().contains(lastLine));
		directions.scrollRectToVisible(lastLine);
		assertTrue(directions.getVisibleRect().contains(lastLine));
		viewport.setViewPosition(new java.awt.Point());
	}

	private static void layoutTree(Container parent) {
		parent.doLayout();
		for (Component child : parent.getComponents()) {
			if (child.isVisible() && child instanceof Container container) {
				layoutTree(container);
			}
		}
	}

	private static void assertVisibleBounds(Container parent) {
		var bounds = new Rectangle(0, 0, parent.getWidth(), parent.getHeight());
		for (Component child : parent.getComponents()) {
			if (!child.isVisible() || child instanceof Box.Filler) {
				continue;
			}
			String name = child.getName() == null ? child.getClass().getSimpleName() : child.getName();
			assertTrue(child.getWidth() > 0 && child.getHeight() > 0, "Empty " + name);
			if (parent instanceof JViewport viewport && child == viewport.getView()) {
				assertTrue(child.getWidth() >= viewport.getWidth() &&
					child.getHeight() >= viewport.getHeight(), "Empty viewport for " + name);
			}
			else {
				assertTrue(bounds.contains(child.getBounds()),
					() -> "Clipped " + name + " " + child.getBounds() + " inside " + bounds);
			}
			if (child instanceof JLabel || child instanceof AbstractButton) {
				assertTrue(child.getWidth() >= child.getPreferredSize().width &&
					child.getHeight() >= child.getPreferredSize().height, "Clipped label " + name);
			}
			if (child instanceof JTextArea text && text.getDocument().getLength() > 0) {
				try {
					var lastGlyph = text.modelToView2D(text.getDocument().getLength() - 1);
					assertNotNull(lastGlyph, name);
					assertTrue(new Rectangle(0, 0, text.getWidth(), text.getHeight()).contains(lastGlyph),
						() -> "Clipped text in " + name + " " + lastGlyph + " inside " + text.getSize());
				}
				catch (BadLocationException e) {
					throw new AssertionError(e);
				}
			}
			if (child instanceof JPanel || child instanceof JScrollPane || child instanceof JViewport ||
					child instanceof JLayeredPane) {
				assertVisibleBounds((Container) child);
			}
		}
	}

	@Test
	void onlyAnAutomaticWizardCanOptOut() throws Exception {
		onEdt(() -> {
			var manual = wizard(root.resolve("unused"), uri -> fail());
			assertFalse(field(manual, "optOut", JButton.class).isVisible());
			click(manual, "optOut");
			assertEquals(SetupWizardDialog.Exit.CLOSED, manual.exit());
			select(manual, Route.PROVIDED);

			var automatic = new SetupWizardDialog(keys, RELEASE, root, List.of(), true, true, true,
				(parent, config, project, ingest) -> fail(), uri -> fail(), (parent, folder) -> fail(),
				(parent, task) -> fail());
			assertTrue(field(automatic, "optOut", JButton.class).isVisible());
			click(automatic, "optOut");
			assertEquals(SetupWizardDialog.Exit.OPTED_OUT, automatic.exit());
			return null;
		});
	}

	@Test
	void wizardCredentialChangesDirectUsersBackToItsTestButton() throws Exception {
		try (var server = publishedServer("one")) {
			var started = new CountDownLatch(1);
			var reply = new CountDownLatch(1);
			server.embeddingsReply((auth, request) -> {
				started.countDown();
				try {
					reply.await(5, TimeUnit.SECONDS);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				return null;
			});
			var uri = URI.create(server.address());
			var wizard = onEdt(() -> {
				var dialog = wizard(root.resolve("unused"), ignored -> fail());
				select(dialog, Route.PROVIDED);
				field(dialog, "server", JTextField.class).setText(server.address());
				click(dialog, "next");
				click(dialog, "test");
				return dialog;
			});
			try {
				assertTrue(started.await(5, TimeUnit.SECONDS));
				keys.useForSession(uri, "changed-while-checking");
			}
			finally {
				reply.countDown();
			}
			await(() -> field(wizard, "test", JButton.class).isEnabled());
			onEdt(() -> {
				assertWizardAuthRetry(wizard);
				click(wizard, "test");
				return null;
			});
			await(() -> field(wizard, "next", JButton.class).isEnabled());
			onEdt(() -> {
				keys.useForSession(uri, "changed-before-next");
				click(wizard, "next");
				assertWizardAuthRetry(wizard);
				wizard.close();
				return null;
			});
		}
	}

	private static void assertWizardAuthRetry(SetupWizardDialog wizard) {
		assertEquals(CHECK, wizard.step());
		assertFalse(field(wizard, "next", JButton.class).isEnabled());
		assertEquals("API key settings changed during the check. Select Test server to check again.",
			field(wizard, "checkStatus", JTextArea.class).getText());
	}

	@Test
	void failedFingerprintKeepsTheUserOnCheck() throws Exception {
		try (var server = publishedServer("one")) {
			server.embeddingsReply((auth, request) ->
				FakeEmbeddingServer.inputs(request).size() > 1 ?
					new FakeEmbeddingServer.Reply(400, "{}") : null);
			var wizard = onEdt(() -> {
				var dialog = wizard(root.resolve("unused"), uri -> fail());
				select(dialog, Route.PROVIDED);
				field(dialog, "server", JTextField.class).setText(server.address());
				click(dialog, "next");
				click(dialog, "test");
				return dialog;
			});
			await(() -> field(wizard, "test", JButton.class).isEnabled());
			onEdt(() -> {
				assertEquals(CHECK, wizard.step());
				assertFalse(field(wizard, "next", JButton.class).isEnabled());
				assertTrue(field(wizard, "checkStatus", JTextArea.class).getText()
					.contains("Identity: not checked"));
				assertTrue(field(wizard, "checkStatus", JTextArea.class).getText()
					.contains("Verify the model identity before continuing"));
				return null;
			});
		}
	}

	@Test
	void editingAndRevertingUrlModelOrAuthInvalidatesApprovalAndInFlightChecks() throws Exception {
		try (var server = publishedServer("one", "two")) {
			var wizard = onEdt(() -> {
				var dialog = wizard(root.resolve("unused"), uri -> fail());
				select(dialog, Route.PROVIDED);
				field(dialog, "server", JTextField.class).setText(server.address());
				click(dialog, "next");
				click(dialog, "test");
				return dialog;
			});
			await(() -> field(wizard, "test", JButton.class).isEnabled());
			for (String editor : List.of("model", "key", "variable", "save", "url")) {
				onEdt(() -> {
					var panel = field(wizard, "connection", ServerConnectionPanel.class);
					child(panel, JComboBox.class).setSelectedItem("two");
					click(wizard, "test");
					return null;
				});
				await(() -> field(wizard, "next", JButton.class).isEnabled());
				if (!"url".equals(editor)) {
					onEdt(() -> {
						revertEdit(wizard, editor);
						assertFalse(field(wizard, "next", JButton.class).isEnabled());
						return null;
					});
				}
				var started = new CountDownLatch(1);
				var released = new CountDownLatch(1);
				var replied = new CountDownLatch(1);
				server.embeddingsReply((auth, request) -> {
					started.countDown();
					try {
						released.await(5, TimeUnit.SECONDS);
					}
					catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					finally {
						replied.countDown();
					}
					return new FakeEmbeddingServer.Reply(500, "{}");
				});
				try {
					onEdt(() -> {
						click(wizard, "test");
						return null;
					});
					assertTrue(started.await(5, TimeUnit.SECONDS));
					var beforeReply = onEdt(() -> {
						revertEdit(wizard, editor);
						assertFalse(field(wizard, "next", JButton.class).isEnabled());
						assertTrue(field(wizard, "test", JButton.class).isEnabled());
						return field(wizard, "checkStatus", JTextArea.class).getText();
					});
					released.countDown();
					assertTrue(replied.await(5, TimeUnit.SECONDS));
					onEdt(() -> {
						assertFalse(field(wizard, "next", JButton.class).isEnabled());
						assertEquals(beforeReply, field(wizard, "checkStatus", JTextArea.class).getText());
						return null;
					});
				}
				finally {
					released.countDown();
					server.embeddingsReply(null);
				}
			}
		}
	}

	@Test
	void cancellingAClearedDraftPreservesBothCredentialLayers() throws Exception {
		URI uri = URI.create("https://example.test");
		keys.save(uri, "EBSIM_WIZARD_PERSISTED_KEY", "persisted-key");
		keys.useForSession(uri, "session-key");
		Path directory = root.resolve("cancelled-cleared-draft");
		onEdt(() -> {
			var dialog = wizard(directory, ignored -> fail());
			select(dialog, Route.PROVIDED);
			field(dialog, "server", JTextField.class).setText(uri.toString());
			var panel = field(dialog, "connection", ServerConnectionPanel.class);
			panel.syncKeyRows();
			var key = child(panel, JPasswordField.class);
			key.setText("draft-key");
			key.setText("");
			assertEquals(0, key.getPassword().length);
			dialog.cancelCallback();
			assertEquals(SetupWizardDialog.Exit.CLOSED, dialog.exit());
			return null;
		});
		assertEquals("session-key", keys.settingsFor(uri).savedKey());
		var persisted = new ApiKeyStore(preferences).settingsFor(uri);
		assertEquals("persisted-key", persisted.savedKey());
		assertEquals("EBSIM_WIZARD_PERSISTED_KEY", persisted.envVarName());
		assertEquals(0, finishCalls.get());
		assertFalse(Files.exists(directory));
	}

	@Test
	void cancelDuringCheckPreservesSavedSettingsAndCreatesNothing() throws Exception {
		try (var server = publishedServer("one")) {
			var started = new CountDownLatch(1);
			var released = new CountDownLatch(1);
			server.embeddingsReply((auth, request) -> {
				started.countDown();
				try {
					released.await(5, TimeUnit.SECONDS);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				return null;
			});
			Path directory = root.resolve("cancelled");
			URI uri = ModelServerEmbeddingProvider.normalizeModelsUri(server.address());
			keys.useForSession(uri, "prior-key");
			try {
				var wizard = onEdt(() -> {
					var dialog = wizard(directory, uriToOpen -> fail());
					select(dialog, Route.PROVIDED);
					field(dialog, "server", JTextField.class).setText(server.address());
					var panel = field(dialog, "connection", ServerConnectionPanel.class);
					panel.syncKeyRows();
					child(panel, JPasswordField.class).setText("draft-key");
					click(dialog, "next");
					click(dialog, "test");
					return dialog;
				});
				assertTrue(started.await(5, TimeUnit.SECONDS));
				onEdt(() -> {
					wizard.close();
					assertEquals(SetupWizardDialog.Exit.CLOSED, wizard.exit());
					return null;
				});
				assertEquals("prior-key", keys.settingsFor(uri).savedKey());
				assertEquals(0, finishCalls.get());
				assertFalse(Files.exists(directory));
			}
			finally {
				released.countDown();
			}
		}
	}

	private static void revertEdit(SetupWizardDialog wizard, String editor) {
		var panel = field(wizard, "connection", ServerConnectionPanel.class);
		switch (editor) {
			case "model" -> {
				var model = child(panel, JComboBox.class);
				model.setSelectedItem("one");
				model.setSelectedItem("two");
			}
			case "key" -> revertText(child(panel, JPasswordField.class), "changed");
			case "variable" -> revertText(child(panel, JTextField.class), "ANOTHER_TEST_KEY");
			case "save" -> {
				var save = child(panel, JCheckBox.class);
				save.doClick(0);
				save.doClick(0);
			}
			case "url" -> revertText(field(wizard, "server", JTextField.class), "http://elsewhere.test");
			default -> fail("Unknown editor");
		}
	}

	private static void revertText(JTextField field, String replacement) {
		String original = field instanceof JPasswordField password ?
			new String(password.getPassword()) : field.getText();
		field.setText(replacement);
		field.setText(original);
	}

	private SetupWizardDialog wizard(Path directory, java.util.function.Consumer<URI> browse) {
		return new SetupWizardDialog(keys, RELEASE, root, List.of(directory.toString()), false,
			false, false, (parent, config, project, ingest) -> {
				assertFalse(project);
				assertFalse(ingest);
				assertTrue(Files.isDirectory(config.directory()));
				finishCalls.incrementAndGet();
				return "Active database selected.";
			}, browse, (parent, folder) -> fail("Unexpected built-in startup"), (parent, task) -> fail());
	}

	private static FakeEmbeddingServer publishedServer(String... models) throws IOException {
		var manifest = FingerprintManifest.shipped();
		var vectors = manifest.vectors();
		var probes = new HashMap<String, float[]>();
		for (int i = 0; i < vectors.length; i++) {
			probes.put(manifest.probes().get(i), vectors[i]);
		}
		var server = FakeEmbeddingServer.start();
		server.modelsListed(List.of(models));
		server.vectorFor(text -> probes.getOrDefault(text, vectors[0]));
		return server;
	}

	private static void select(SetupWizardDialog wizard, Route route) {
		field(wizard, route.name(), JRadioButton.class).doClick(0);
		click(wizard, "next");
		assertEquals(CONNECT, wizard.step());
	}

	private static void click(SetupWizardDialog wizard, String name) {
		var button = field(wizard, name, JButton.class);
		assertTrue(button.isEnabled(), name);
		button.doClick(0);
	}

	private static <T extends Component> T field(SetupWizardDialog wizard, String name, Class<T> type) {
		return type.cast(find(wizard, type, name));
	}

	private static <T extends Component> T child(Container parent, Class<T> type) {
		return type.cast(find(parent, type, null));
	}

	private static Component find(Object parent, Class<?> type, String name) {
		Component found = lookup(parent instanceof SetupWizardDialog wizard ? wizard.getComponent() :
			(Component) parent, type, name);
		assertNotNull(found, name == null ? type.getSimpleName() : name);
		return found;
	}

	private static Component lookup(Component component, Class<?> type, String name) {
		if (type.isInstance(component) && (name == null || name.equals(component.getName()))) {
			return component;
		}
		if (component instanceof Container container) {
			for (Component child : container.getComponents()) {
				Component found = lookup(child, type, name);
				if (found != null) {
					return found;
				}
			}
		}
		return null;
	}

	private static void await(BooleanSupplier condition) throws Exception {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
		while (!onEdt(condition::getAsBoolean)) {
			assertTrue(System.nanoTime() < deadline, "Timed out waiting for wizard");
			Thread.sleep(20);
		}
	}

	private static <T> T onEdt(Callable<T> call) throws Exception {
		var task = new FutureTask<>(call);
		SwingUtilities.invokeAndWait(task);
		return task.get();
	}
}
