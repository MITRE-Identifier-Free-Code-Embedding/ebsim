package ghidra.features.bsim.embedding.headless;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseMetadata;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.ServerCheckException;
import ghidra.features.bsim.embedding.program.ProgramIngestResult;
import ghidra.features.bsim.embedding.source.RepoIngestResult;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

class HeadlessResultWriterTest {

	private static JsonObject writeError(Throwable t) throws IOException {
		try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
			return JsonParser.parseString(writer.writeError("configure-db", t)).getAsJsonObject();
		}
	}

	@Test
	void serverCheckErrorCarriesExplanationStageAndVerifyCommands() throws Exception {
		ServerCheckException e = new ServerCheckException(ServerCheckException.Stage.EMBEDDINGS,
			"No embeddings endpoint.", List.of("curl http://h/v1/models", "curl http://h/v1/embeddings"),
			new java.net.ConnectException("refused"));
		JsonObject json = writeError(new RuntimeException("wrapped", e));
		assertEquals("No embeddings endpoint.", json.get("message").getAsString());
		assertEquals("EMBEDDINGS", json.get("stage").getAsString());
		assertEquals(2, json.getAsJsonArray("verify").size());
		assertEquals("curl http://h/v1/models", json.getAsJsonArray("verify").get(0).getAsString());
		assertEquals("java.net.ConnectException", json.get("exceptionClass").getAsString());
	}

	@Test
	void identityRefusalErrorHasStageAndDecisionMessage() throws Exception {
		String message = "This database holds vectors from the published model, but the server " +
			"runs another model. Adding functions is refused.";
		IdentityRefusedException refusal = new IdentityRefusedException(new IdentityDecision(
			false, false, IdentityDecision.Severity.WARNING, message, null, null));
		JsonObject json = writeError(new IOException("wrapped", refusal));
		assertEquals("IDENTITY", json.get("stage").getAsString());
		assertEquals(message, json.get("message").getAsString());
		assertFalse(json.has("remedy"));
	}

	@Test
	void invalidBuiltinAddressReportsUnknownEngine(@TempDir Path dir) throws Exception {
		String address = "ebsim-builtin:invalid";
		var config = new EmbeddingDatabaseConfig(dir, address, "published-alias", 8);
		try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
			var summary = json(writer.writeConfigured(config, uncheckedReport(publishedIdentity())));
			assertEquals(address, summary.get("serverAddress").getAsString());
			var engine = summary.getAsJsonObject("engine");
			assertNotNull(engine);
			assertEquals(Set.of("address", "state", "device", "build", "modelFile"), engine.keySet());
			assertEquals(address, engine.get("address").getAsString());
			assertEquals("unknown", engine.get("state").getAsString());
			assertTrue(engine.get("device").isJsonNull());
			assertTrue(engine.get("build").isJsonNull());
			assertTrue(engine.get("modelFile").isJsonNull());
		}
	}

	@Test
	void statusCarriesPublishedIdentityFields(@TempDir Path dir) throws Exception {
		DatabaseIdentity published = publishedIdentity();
		IdentityDecision decision = new IdentityDecision(true, false, IdentityDecision.Severity.NOTE,
			"Model recognized.", null, null);
		IdentityReport report = new IdentityReport(published, Optional.of(decision), true,
			Optional.of(dir.resolve("ebsim-rebuild.lock")), false,
			Optional.of(FingerprintResult.Verdict.PUBLISHED));
		try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
			JsonObject summary = json(writer.writeStatus(metadata(dir), List.of(), null, report));
			assertFalse(summary.has("engine"));
			JsonObject identity = summary.getAsJsonObject("identity");
			assertEquals("published", identity.get("kind").getAsString());
			assertEquals(published.modelId(), identity.get("modelId").getAsString());
			assertEquals("trim-v1, max 32767 tokens", identity.get("inputRule").getAsString());
			assertEquals("2026-11-25", identity.get("verifiedOn").getAsString());
			assertEquals(published.verifiedBy(), identity.get("verifiedBy").getAsString());
			assertTrue(identity.get("storedRows").isJsonNull());
			assertTrue(identity.get("differingBodies").isJsonNull());
			assertTrue(identity.get("rebuildRunning").getAsBoolean());
			assertTrue(identity.get("backupPresent").getAsBoolean());
			JsonObject server = identity.getAsJsonObject("server");
			assertEquals("published", server.get("verdict").getAsString());
			assertEquals("note", server.get("severity").getAsString());
			assertEquals(decision.message(), server.get("message").getAsString());
		}
	}

	@Test
	void legacyStatusCarriesScanCounts(@TempDir Path dir) throws Exception {
		assertLegacyStatus(LegacyDatabaseFixture.withDiffering(dir.resolve("differing")),
			"legacy-differing", 6, 3);
		assertLegacyStatus(LegacyDatabaseFixture.clean(dir.resolve("clean")), "legacy-clean", 3, 0);
	}

	@Test
	void ingestCarriesCutInputsAndDecisionMessage() throws Exception {
		IdentityDecision decision = new IdentityDecision(true, false, IdentityDecision.Severity.NOTE,
			"Recorded the published model. The stored model name was updated.", null,
			publishedIdentity());
		IdentityReport report = uncheckedReport(decision.toRecord());
		Program program = (Program) Proxy.newProxyInstance(Program.class.getClassLoader(),
			new Class<?>[] { Program.class }, (proxy, method, args) -> switch (method.getName()) {
				case "getName" -> "test.bin";
				case "getExecutableMD5" -> "0123456789abcdef0123456789abcdef";
				default -> throw new UnsupportedOperationException(method.getName());
			});
		try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
			JsonObject programSummary = json(writer.writeProgramIngest(
				new ProgramIngestResult(4, 0, 4, 4, 2, decision), program, report));
			JsonObject repoSummary = json(writer.writeRepoIngest(
				new RepoIngestResult("repo", "main", "c", 4, 0, 4, 4, 2, decision), report));
			for (JsonObject summary : List.of(programSummary, repoSummary)) {
				assertEquals(2, summary.get("cutInputs").getAsInt());
				assertEquals("published", summary.getAsJsonObject("identity").get("kind").getAsString());
				assertEquals(decision.message(), summary.get("identityMessage").getAsString());
			}
		}
	}

	@Test
	void rebuildSummaryReportsBothScopesAndBackup(@TempDir Path dir) throws Exception {
		DatabaseIdentity published = publishedIdentity();
		Path backup = dir.resolve("functions.tsv.before-rebuild");
		String nameNote = "The stored model name changed from old to new.";
		try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
			for (RebuildScope scope : RebuildScope.values()) {
				boolean all = scope == RebuildScope.ALL_ROWS;
				RebuildResult result = new RebuildResult(scope, 4, all ? 4 : 2, all ? 0 : 2, 1,
					2, backup, published, nameNote);
				JsonObject summary = json(writer.writeRebuild(result, uncheckedReport(published)));
				assertEquals("rebuild-vectors", summary.get("command").getAsString());
				assertEquals(all ? "all-rows" : "differing-rows", summary.get("scope").getAsString());
				assertEquals(4, summary.get("rows").getAsInt());
				assertEquals(result.reembedded(), summary.get("reembedded").getAsInt());
				assertEquals(result.unchanged(), summary.get("unchanged").getAsInt());
				assertEquals(1, summary.get("keptVerbatim").getAsInt());
				assertEquals(2, summary.get("cutInputs").getAsInt());
				assertEquals(backup.toString(), summary.get("backup").getAsString());
				assertEquals(nameNote, summary.get("nameNote").getAsString());
			}
		}
	}

	@Test
	void absentRebuildNameNoteIsOmittedWhileIdentityNullsRemain(@TempDir Path dir) throws Exception {
		var published = publishedIdentity();
		var result = new RebuildResult(RebuildScope.ALL_ROWS, 1, 1, 0, 0, 0,
			dir.resolve("backup"), published, null);
		try (var writer = HeadlessResultWriter.open(null, false)) {
			JsonObject summary = json(writer.writeRebuild(result, uncheckedReport(published)));
			assertFalse(summary.has("nameNote"));
			assertTrue(summary.getAsJsonObject("identity").get("storedRows").isJsonNull());
		}
	}

	@Test
	void differingLegacyIdentityRefusalHasRemedy() throws Exception {
		IdentityRefusedException refusal = new IdentityRefusedException(new IdentityDecision(
			false, false, IdentityDecision.Severity.WARNING, "Three stored bodies differ.", null, null));
		try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
			JsonObject json = json(writer.writeError("ingest-source", refusal,
				DatabaseIdentity.Kind.LEGACY_DIFFERING));
			assertEquals("IDENTITY", json.get("stage").getAsString());
			assertEquals("--command rebuild-vectors --only-differing --apply",
				json.get("remedy").getAsString());
		}
	}

	@Test
	void configureRefusalExplainsHowToConsent() throws Exception {
		String mismatch = "The server at http://server:8080 is not BUSTA-IFCE-Qwen3-0.6B.";
		IdentityRefusedException refusal = new IdentityRefusedException(new IdentityDecision(
			false, false, IdentityDecision.Severity.WARNING, "Custom model was declined.", null, null),
			mismatch);
		JsonObject json = writeError(refusal);
		assertEquals("IDENTITY", json.get("stage").getAsString());
		assertEquals(mismatch + " Pass --allow-custom-model to create a custom-model database.",
			json.get("message").getAsString());
	}

	@Test
	void otherErrorsAreUnchanged() throws Exception {
		JsonObject json = writeError(new IllegalStateException("boom"));
		assertEquals("boom", json.get("message").getAsString());
		assertFalse(json.has("stage"));
		assertFalse(json.has("verify"));
	}

	private static void assertLegacyStatus(Path dir, String kind, int rows, int differing)
			throws Exception {
		IdentityReport report = IdentityGuard.report(
			EmbeddingDatabaseConfigService.open(dir, null, null, null), TaskMonitor.DUMMY);
		try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
			JsonObject identity = json(writer.writeStatus(metadata(dir), List.of(), null, report))
					.getAsJsonObject("identity");
			assertEquals(kind, identity.get("kind").getAsString());
			assertEquals(rows, identity.get("storedRows").getAsInt());
			assertEquals(differing, identity.get("differingBodies").getAsInt());
			assertEquals("not-checked", identity.getAsJsonObject("server").get("verdict").getAsString());
		}
	}

	private static JsonObject json(String value) {
		return JsonParser.parseString(value).getAsJsonObject();
	}

	private static EmbeddingDatabaseMetadata metadata(Path dir) {
		return new EmbeddingDatabaseMetadata(dir, "http://127.0.0.1:1", "server-listed-model", 8);
	}

	private static DatabaseIdentity publishedIdentity() {
		return DatabaseIdentity.published("BUSTA-IFCE-Qwen3-0.6B", InputRule.DEFAULT, 0.99,
			LocalDate.of(2026, 11, 25));
	}

	private static IdentityReport uncheckedReport(DatabaseIdentity identity) {
		return new IdentityReport(identity, Optional.empty(), false, Optional.empty(), false,
			Optional.empty());
	}
}
