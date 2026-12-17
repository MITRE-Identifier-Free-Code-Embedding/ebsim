package ghidra.features.bsim.embedding.headless;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.engine.DownloadConsent;

class HeadlessEngineOptionsTest {
	@Test
	void engineBuiltinRequiresConfigureDb() {
		assertThrows(IllegalArgumentException.class, () -> options("status", "--engine", "builtin"));
		assertTrue(options("configure_db", "--engine", "builtin").builtin());
		assertTrue(options("configure-db", "--engine=builtin").builtin());
	}

	@Test
	void serverAndEngineTogetherAreRefused() {
		var failure = assertThrows(IllegalArgumentException.class, () ->
			options("configure-db", "--engine", "builtin", "--server", "https://example.test"));
		assertTrue(failure.getMessage().contains("--server"));
	}

	@Test
	void builtinRejectsRemoteServerOptions() {
		for (String option : List.of("--model=remote", "--dimension=4", "--allow-custom-model",
				"--api-key-env=MY_KEY")) {
			String flag = option.split("=", 2)[0];
			var failure = assertThrows(IllegalArgumentException.class, () ->
				options("configure-db", "--engine", "builtin", option));
			assertEquals("--engine builtin cannot be combined with " + flag, failure.getMessage());
		}
	}

	@Test
	void unknownEngineValueIsRefused() {
		for (String arg : List.of("--engine=external", "--engine=", "--engine")) {
			var failure = assertThrows(IllegalArgumentException.class, () -> options("configure-db", arg));
			assertEquals("--engine accepts only \"builtin\"", failure.getMessage());
		}
	}

	@Test
	void allowDownloadDefaultsToFalse() {
		var options = options("configure-db", "--engine", "builtin");
		assertFalse(options.allowDownload());
		assertNull(options.folder());
	}

	@Test
	void engineFolderIsAbsolute(@TempDir Path dir) {
		assertEquals(dir, options("ingest-program", "--engine-folder", dir.toString()).folder());
		assertThrows(IllegalArgumentException.class, () ->
			options("ingest-program", "--engine-folder", "relative"));
	}

	@Test
	void runOptionsAllowDownloadOnlyWithTheFlag(@TempDir Path dir) {
		var approved = options("ingest-program", "--engine-folder", dir.toString(), "--allow-download");
		assertTrue(approved.allowDownload());
		assertEquals(dir, approved.runOptions().folder());
		assertSame(DownloadConsent.ALLOW, approved.runOptions().consent());
		assertSame(DownloadConsent.NEVER, options("ingest-program").runOptions().consent());
		assertSame(DownloadConsent.NEVER,
			options("ingest-program", "--allow-download=false").runOptions().consent());
	}

	private static HeadlessEngineOptions options(String command, String... arguments) {
		return HeadlessEngineOptions.from(HeadlessArguments.parse(arguments), command);
	}
}
