package ghidra.features.bsim.embedding.identity;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.time.LocalDate;
import java.util.OptionalInt;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.identity.DatabaseIdentity.Kind;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.identity.IdentityDecision.Severity;

class IdentityPolicyTest {

	private static final String P = "BUSTA-IFCE-Qwen3-0.6B";
	private static final String SERVER = "the server at http://127.0.0.1:9 (model bsim-code-embed)";
	private static final String SERVER_CAPITAL =
		"The server at http://127.0.0.1:9 (model bsim-code-embed)";
	private static final LocalDate RECORDED_ON = LocalDate.of(2026, 1, 5);
	private static final LocalDate TODAY = LocalDate.of(2026, 11, 25);
	private static final int PROBES = FingerprintManifest.PUBLISHED_PROBE_COUNT;
	private static final int DIM = 8;
	private static final double THRESHOLD = 0.995;

	private static final FingerprintManifest MANIFEST = manifest();
	private static final float[][] CUSTOM_VECTORS = SyntheticManifest.vectors(11, PROBES, DIM);
	private static final float[][] OTHER_VECTORS = SyntheticManifest.vectors(23, PROBES, DIM);

	private static final DatabaseIdentity PUBLISHED_DB =
		DatabaseIdentity.published(P, InputRule.DEFAULT, 0.99, RECORDED_ON);
	private static final DatabaseIdentity CUSTOM_DB =
		DatabaseIdentity.custom(CUSTOM_VECTORS, InputRule.DEFAULT, THRESHOLD, RECORDED_ON);
	private static final DatabaseIdentity CLEAN_LEGACY_DB =
		DatabaseIdentity.legacy(new BodyScanResult(6, 0, 600, 1_700_000_000_000L));
	private static final DatabaseIdentity DIFFERING_LEGACY_DB =
		DatabaseIdentity.legacy(new BodyScanResult(6, 3, 600, 1_700_000_000_000L));

	private static final String CHECK_FAILED_DETAIL =
		"The server's model could not be checked: HTTP 503 Service Unavailable.";

	private static final String DIFFERING_MESSAGE = "Stored functions embedded from text that " +
		"starts or ends with space characters EBSim now removes: 3 of 6. Searching still works; " +
		"adding functions is refused until they are re-embedded.";

	private static final String NEW_EMPTY_QUESTION =
		"This server is not " + P + ". Create a custom-model database?";

	private static FingerprintManifest manifest() {
		try {
			return FingerprintManifest.parse(SyntheticManifest.json(7, PROBES, DIM, THRESHOLD));
		}
		catch (IOException e) {
			throw new AssertionError(e);
		}
	}

	private static FingerprintResult published() {
		return published(OptionalInt.empty());
	}

	private static FingerprintResult published(OptionalInt context) {
		return new FingerprintResult(Verdict.PUBLISHED, 0.999, "The server runs " + P + ".",
			context, MANIFEST.vectors());
	}

	private static FingerprintResult databaseCustom() {
		return new FingerprintResult(Verdict.DATABASE_CUSTOM, 0.999,
			"The server runs this database's custom model, not " + P + ".", OptionalInt.empty(),
			CUSTOM_VECTORS);
	}

	private static FingerprintResult different() {
		return different(OTHER_VECTORS, OptionalInt.empty());
	}

	private static FingerprintResult different(float[][] vectors, OptionalInt context) {
		return new FingerprintResult(Verdict.DIFFERENT, 0.1,
			"The server runs a different model, not " + P + ".", context, vectors);
	}

	private static FingerprintResult checkFailed() {
		return checkFailed(CHECK_FAILED_DETAIL);
	}

	private static FingerprintResult checkFailed(String detail) {
		return new FingerprintResult(Verdict.CHECK_FAILED, Double.NaN, detail,
			OptionalInt.empty(), null);
	}

	private static IdentityDecision decide(DatabaseIdentity database, FingerprintResult server) {
		return decide(database, server, InputRule.DEFAULT);
	}

	private static IdentityDecision decide(DatabaseIdentity database, FingerprintResult server,
			InputRule current) {
		return IdentityPolicy.decide(database, server, MANIFEST, current, SERVER, TODAY);
	}

	/** {@link IdentityPolicy#decide} for a build without a usable shipped manifest. */
	private static IdentityDecision decideWithoutManifest(DatabaseIdentity database,
			FingerprintResult server) {
		return IdentityPolicy.decide(database, server, null, InputRule.DEFAULT, SERVER, TODAY);
	}

	private static void assertDecision(IdentityDecision d, boolean addAllowed,
			boolean needsCustomConsent, Severity severity, String message, String consentQuestion,
			Kind toRecord) {
		assertAll(() -> assertEquals(addAllowed, d.addAllowed(), "addAllowed"),
			() -> assertEquals(needsCustomConsent, d.needsCustomConsent(), "needsCustomConsent"),
			() -> assertEquals(severity, d.severity(), "severity"),
			() -> assertEquals(message, d.message(), "message"),
			() -> assertEquals(consentQuestion, d.consentQuestion(), "consentQuestion"),
			() -> assertEquals(toRecord, d.toRecord() == null ? null : d.toRecord().kind(),
				"toRecord"));
	}

	private static String checkFailedMessage() {
		return checkFailedMessage("HTTP 503 Service Unavailable");
	}

	private static String checkFailedMessage(String reason) {
		return "Could not verify the model of " + SERVER + ": " + reason +
			". Adding functions is refused until the check succeeds. " +
			"Searching for new functions needs the embedding server. " +
			"Reverse Search over stored functions still works.";
	}

	private static void assertRecordedToday(DatabaseIdentity record) {
		assertEquals(TODAY, record.verifiedOn());
		assertEquals(EbsimVersion.current(), record.verifiedBy());
		assertEquals(InputRule.DEFAULT, record.inputRule());
		assertEquals(THRESHOLD, record.threshold());
	}

	@Test
	void publishedMatchAllowsAdd() {
		IdentityDecision d = decide(PUBLISHED_DB, published());
		assertDecision(d, true, false, Severity.OK,
			SERVER_CAPITAL + " runs " + P + ", the model of this database.", null, Kind.PUBLISHED);
		assertEquals(P, d.toRecord().modelId());
		assertRecordedToday(d.toRecord());
	}

	@Test
	void publishedVsDifferentRefusesAddAndNamesBoth() {
		String message = "This database holds vectors from " + P + ", but " + SERVER +
			" runs a different model. Searching still works, but scores may be meaningless; " +
			"adding functions is refused.";
		assertDecision(decide(PUBLISHED_DB, different()), false, false, Severity.WARNING, message,
			null, null);
		// A server matching a custom identity is another model for a published database too.
		assertDecision(decide(PUBLISHED_DB, databaseCustom()), false, false, Severity.WARNING,
			message, null, null);
	}

	@Test
	void publishedRecordOfAnotherModelIdIsNeverAMatch() {
		DatabaseIdentity other =
			DatabaseIdentity.published("Other-Model-1B", InputRule.DEFAULT, THRESHOLD, RECORDED_ON);
		String message = "This database holds vectors from Other-Model-1B, but this EBSim " +
			"recognizes only " + P + ". Searching still works, but scores may be meaningless; " +
			"adding functions is refused. Run Rebuild vectors to re-embed it with the current " +
			"model, or use the EBSim version that made it.";
		for (FingerprintResult server : new FingerprintResult[] { published(), different(),
			checkFailed() }) {
			assertDecision(decide(other, server), false, false, Severity.WARNING, message, null,
				null);
		}
	}

	@Test
	void customMatchNotes() {
		IdentityDecision d = decide(CUSTOM_DB, databaseCustom());
		assertDecision(d, true, false, Severity.NOTE,
			"Custom model: results are not from the published " + P + ".", null, Kind.CUSTOM);
		assertRecordedToday(d.toRecord());
		// The refreshed record keeps the database's own probe vectors.
		assertArrayEquals(CUSTOM_VECTORS, d.toRecord().customVectors());
	}

	@Test
	void customVsOtherRefuses() {
		String message = "This database holds vectors from a custom model, but " + SERVER +
			" does not match it. Searching still works, but scores may be meaningless; adding " +
			"functions is refused.";
		assertDecision(decide(CUSTOM_DB, different()), false, false, Severity.WARNING, message,
			null, null);
		assertDecision(decide(CUSTOM_DB, published()), false, false, Severity.WARNING, message,
			null, null);
	}

	@Test
	void cleanLegacyPublishedAllowsAddAndRecordsPublished() {
		IdentityDecision d = decide(CLEAN_LEGACY_DB, published());
		assertDecision(d, true, false, Severity.NOTE,
			"Model not yet verified: this database was made by EBSim 1.3 or earlier and has no " +
				"recorded model. " + SERVER_CAPITAL + " runs " + P + ".",
			null, Kind.PUBLISHED);
		assertEquals(P, d.toRecord().modelId());
		assertRecordedToday(d.toRecord());
	}

	@Test
	void cleanLegacyDifferentAsksTheLegacyQuestion() {
		IdentityDecision d = decide(CLEAN_LEGACY_DB, different());
		assertDecision(d, true, true, Severity.NOTE,
			"Model not yet verified: this database was made by EBSim 1.3 or earlier and has no " +
				"recorded model, and " + SERVER + " is not " + P + ". Searching still works, " +
				"but scores may be meaningless if another model built it.",
			"This database has no recorded model, and " + SERVER + " is not " + P + ". Record " +
				"this server's model as the database's custom model? Choose this only if the " +
				"same model built the database.",
			Kind.CUSTOM);
		assertArrayEquals(OTHER_VECTORS, d.toRecord().customVectors());
		assertRecordedToday(d.toRecord());
	}

	@Test
	void cleanLegacyCheckFailedRefusesAdd() {
		assertDecision(decide(CLEAN_LEGACY_DB, checkFailed()), false, false, Severity.WARNING,
			checkFailedMessage(), null, null);
	}

	@Test
	void cleanLegacyWithNoRowsDecidesLikeANewEmptyDatabase() {
		// A functions.tsv whose rows are all unparsable scans clean with 0 rows.
		DatabaseIdentity noRows = DatabaseIdentity.legacy(new BodyScanResult(0, 0, 40, 1L));
		assertEquals(decide(DatabaseIdentity.NEW_EMPTY, published()),
			decide(noRows, published()));
		assertEquals(decide(DatabaseIdentity.NEW_EMPTY, different()),
			decide(noRows, different()));
		assertEquals(decide(DatabaseIdentity.NEW_EMPTY, checkFailed()),
			decide(noRows, checkFailed()));
	}

	@Test
	void differingLegacyRefusesAddWhateverTheServer() {
		for (FingerprintResult server : new FingerprintResult[] { published(), different(),
			checkFailed() }) {
			assertDecision(decide(DIFFERING_LEGACY_DB, server), false, false, Severity.WARNING,
				DIFFERING_MESSAGE, null, null);
		}
	}

	@Test
	void unscannedLegacyNotesSearchAndRefusesAdd() {
		String message = "Model not yet verified: this database was made by EBSim 1.3 or " +
			"earlier and its stored functions have not been checked yet. Searching still works.";
		for (FingerprintResult server : new FingerprintResult[] { published(), different(),
			checkFailed() }) {
			assertDecision(decide(DatabaseIdentity.LEGACY_UNSCANNED, server), false, false,
				Severity.NOTE, message, null, null);
		}
	}

	@Test
	void invalidIdentityRefusesAdd() {
		DatabaseIdentity invalid =
			DatabaseIdentity.invalid("identity.kind 'borrowed' is not published or custom");
		String message = "This database's identity record is unreadable (identity.kind " +
			"'borrowed' is not published or custom). Run Rebuild vectors to record it again.";
		for (FingerprintResult server : new FingerprintResult[] { published(), different(),
			checkFailed() }) {
			assertDecision(decide(invalid, server), false, false, Severity.WARNING, message, null,
				null);
		}
	}

	@Test
	void newEmptyPublishedRecordsOnFirstAdd() {
		IdentityDecision d = decide(DatabaseIdentity.NEW_EMPTY, published());
		assertDecision(d, true, false, Severity.OK, SERVER_CAPITAL + " runs " + P +
			", the model of this database.", null, Kind.PUBLISHED);
		assertEquals(P, d.toRecord().modelId());
		assertRecordedToday(d.toRecord());
	}

	@Test
	void newEmptyDifferentNeedsConsent() {
		IdentityDecision d = decide(DatabaseIdentity.NEW_EMPTY, different());
		assertDecision(d, true, true, Severity.NOTE, NEW_EMPTY_QUESTION, NEW_EMPTY_QUESTION,
			Kind.CUSTOM);
		assertArrayEquals(OTHER_VECTORS, d.toRecord().customVectors());
		assertRecordedToday(d.toRecord());
	}

	@Test
	void serverVectorsThatCannotBeRecordedRefuseTheCustomRecordCleanly() {
		float[][] nonFinite = SyntheticManifest.vectors(23, PROBES, DIM);
		nonFinite[4][2] = Float.NaN;
		float[][] allZero = SyntheticManifest.vectors(23, PROBES, DIM);
		allZero[0] = new float[DIM];
		float[][] tooFew = SyntheticManifest.vectors(23, 2, DIM);
		float[][] missing = SyntheticManifest.vectors(23, PROBES, DIM);
		missing[3] = null;
		float[][] empty = SyntheticManifest.vectors(23, PROBES, DIM);
		empty[3] = new float[0];
		float[][] ragged = SyntheticManifest.vectors(23, PROBES, DIM);
		ragged[5] = new float[DIM - 1];
		ragged[5][0] = 1.0f;
		String start = SERVER_CAPITAL + " is not " + P + ", and its probe vectors cannot be recorded " +
			"as a custom model (";
		String end = "). Adding functions is refused.";
		for (DatabaseIdentity database : new DatabaseIdentity[] { DatabaseIdentity.NEW_EMPTY,
			CLEAN_LEGACY_DB }) {
			assertDecision(decide(database, different(nonFinite, OptionalInt.empty())), false,
				false, Severity.WARNING, start + "probe vector 4 holds NaN" + end, null, null);
			assertDecision(decide(database, different(allZero, OptionalInt.empty())), false,
				false, Severity.WARNING, start + "probe vector 0 is all zero" + end, null, null);
			assertDecision(decide(database, different(tooFew, OptionalInt.empty())), false, false,
				Severity.WARNING,
				start + "the server sent 2 probe vectors, not " + PROBES + end, null, null);
			assertDecision(decide(database, different(null, OptionalInt.empty())), false, false,
				Severity.WARNING, start + "the server sent no probe vectors" + end, null, null);
			assertDecision(decide(database, different(missing, OptionalInt.empty())), false,
				false, Severity.WARNING, start + "probe vector 3 is empty" + end, null, null);
			assertDecision(decide(database, different(empty, OptionalInt.empty())), false, false,
				Severity.WARNING, start + "probe vector 3 is empty" + end, null, null);
			assertDecision(decide(database, different(ragged, OptionalInt.empty())), false, false,
				Severity.WARNING, start + "probe vector 5 has 7 dimensions, probe vector 0 has 8" +
					end,
				null, null);
		}
	}

	@Test
	void checkFailedCopyStatesTheReasonOnceInSentenceCase() {
		// The checker's own prefix is not repeated, and a capitalized word starting the reason is
		// lowercased after the colon; an acronym or a class name stays as it is.
		assertEquals(checkFailedMessage("connection refused"), decide(PUBLISHED_DB,
			checkFailed("The server's model could not be checked: Connection refused.")).message());
		assertEquals(checkFailedMessage("the check was interrupted"), decide(PUBLISHED_DB,
			checkFailed("The server's model could not be checked: the check was interrupted."))
					.message());
		assertEquals(checkFailedMessage("SocketTimeoutException"), decide(PUBLISHED_DB,
			checkFailed("The server's model could not be checked: SocketTimeoutException."))
					.message());
		assertEquals(checkFailedMessage("HTTP 503"),
			decide(PUBLISHED_DB, checkFailed("HTTP 503")).message());
		for (String none : new String[] { null, "", "  ", "." }) {
			assertDecision(decide(PUBLISHED_DB, checkFailed(none)), false, false,
				Severity.WARNING, checkFailedMessage("no reason was given"), null, null);
		}
	}

	@Test
	void databaseCustomVerdictWithoutCustomRecordAsksForConsent() {
		// The checker never reports it for these kinds; if it did, it is another model.
		IdentityDecision newEmpty = decide(DatabaseIdentity.NEW_EMPTY, databaseCustom());
		assertDecision(newEmpty, true, true, Severity.NOTE, NEW_EMPTY_QUESTION,
			NEW_EMPTY_QUESTION, Kind.CUSTOM);
		assertArrayEquals(CUSTOM_VECTORS, newEmpty.toRecord().customVectors());
		IdentityDecision legacy = decide(CLEAN_LEGACY_DB, databaseCustom());
		assertEquals(decide(CLEAN_LEGACY_DB, different(CUSTOM_VECTORS, OptionalInt.empty())),
			legacy);
		assertTrue(legacy.needsCustomConsent());
	}

	@Test
	void missingShippedManifestRefusesAddsAndKeepsSearching() {
		String message = "This EBSim build has no usable fingerprint manifest, so the model of " +
			SERVER + " cannot be verified. Searching still works; adding functions is refused " +
			"until the extension is reinstalled from an official build.";
		FingerprintResult missing = checkFailed(
			FingerprintManifest.FingerprintUnavailableException.MISSING);
		for (DatabaseIdentity database : new DatabaseIdentity[] { PUBLISHED_DB, CUSTOM_DB,
			CLEAN_LEGACY_DB, DatabaseIdentity.NEW_EMPTY,
			DatabaseIdentity.published("Other-Model-1B", InputRule.DEFAULT, THRESHOLD,
				RECORDED_ON) }) {
			for (FingerprintResult server : new FingerprintResult[] { missing, published(),
				databaseCustom(), different() }) {
				assertDecision(decideWithoutManifest(database, server), false, false,
					Severity.NOTE, message, null, null);
			}
		}
		// What the database alone decides still decides, with its own remedy.
		assertEquals(DIFFERING_MESSAGE,
			decideWithoutManifest(DIFFERING_LEGACY_DB, missing).message());
		assertEquals(decide(DatabaseIdentity.LEGACY_UNSCANNED, missing),
			decideWithoutManifest(DatabaseIdentity.LEGACY_UNSCANNED, missing));
		DatabaseIdentity invalid = DatabaseIdentity.invalid("bad base64");
		assertEquals(decide(invalid, missing), decideWithoutManifest(invalid, missing));
		DatabaseIdentity olderRule = DatabaseIdentity.published(P,
			InputRule.DEFAULT.withMaxTokens(8191), THRESHOLD, RECORDED_ON);
		assertEquals(decide(olderRule, missing), decideWithoutManifest(olderRule, missing));
	}

	@Test
	void checkFailedRefusesAddNeverCallsItAMismatch() {
		for (DatabaseIdentity database : new DatabaseIdentity[] { PUBLISHED_DB, CUSTOM_DB,
			DatabaseIdentity.NEW_EMPTY }) {
			IdentityDecision d = decide(database, checkFailed());
			assertDecision(d, false, false, Severity.WARNING, checkFailedMessage(), null, null);
			assertFalse(d.message().contains("different model"), d.message());
		}
	}

	@Test
	void inputRuleMismatchRefuses() {
		InputRule current = InputRule.DEFAULT;
		InputRule older = InputRule.DEFAULT.withMaxTokens(8191);
		DatabaseIdentity published =
			DatabaseIdentity.published(P, older, THRESHOLD, RECORDED_ON);
		DatabaseIdentity custom =
			DatabaseIdentity.custom(CUSTOM_VECTORS, older, THRESHOLD, RECORDED_ON);
		String message = "This database was built with input rule 'trim-v1, max 8191 tokens' " +
			"and this EBSim sends 'trim-v1, max 32767 tokens'. Adding functions is refused; " +
			"Rebuild vectors re-embeds it under the current rule.";
		assertDecision(decide(published, published(), current), false, false, Severity.WARNING,
			message, null, null);
		assertDecision(decide(custom, databaseCustom(), current), false, false, Severity.WARNING,
			message, null, null);
		// Decided without the server: a failed check does not hide it.
		assertDecision(decide(published, checkFailed(), current), false, false, Severity.WARNING,
			message, null, null);
		assertDecision(decide(custom, checkFailed(), current), false, false, Severity.WARNING,
			message, null, null);
	}

	@Test
	void smallServerContextWarns() {
		String context = " The server reports a context of 8192 tokens, below this database's " +
			"cap of 32767; long functions may be cut silently by the server. Start it with a " +
			"context of at least 32768.";
		OptionalInt small = OptionalInt.of(8192);

		assertDecision(decide(PUBLISHED_DB, published(small)), true, false, Severity.NOTE,
			SERVER_CAPITAL + " runs " + P + ", the model of this database." + context, null,
			Kind.PUBLISHED);
		assertDecision(decide(DatabaseIdentity.NEW_EMPTY, published(small)), true, false,
			Severity.NOTE, SERVER_CAPITAL + " runs " + P +
				", the model of this database." + context,
			null, Kind.PUBLISHED);
		assertDecision(decide(CLEAN_LEGACY_DB, published(small)), true, false, Severity.NOTE,
			"Model not yet verified: this database was made by EBSim 1.3 or earlier and has no " +
				"recorded model. " + SERVER_CAPITAL + " runs " + P + "." + context,
			null, Kind.PUBLISHED);
		FingerprintResult smallCustom = new FingerprintResult(Verdict.DATABASE_CUSTOM, 0.999,
			"custom", small, CUSTOM_VECTORS);
		assertDecision(decide(CUSTOM_DB, smallCustom), true, false, Severity.NOTE,
			"Custom model: results are not from the published " + P + "." + context, null,
			Kind.CUSTOM);
		// The question carries the warning too, so it is seen before anyone consents.
		assertDecision(decide(DatabaseIdentity.NEW_EMPTY, different(OTHER_VECTORS, small)), true,
			true, Severity.NOTE, NEW_EMPTY_QUESTION + context, NEW_EMPTY_QUESTION + context,
			Kind.CUSTOM);

		// Exactly the cap plus the end-of-text token is enough; a refused add says nothing of it.
		assertEquals(Severity.OK,
			decide(PUBLISHED_DB, published(OptionalInt.of(32768))).severity());
		assertFalse(decide(CUSTOM_DB, different(OTHER_VECTORS, small)).message()
				.contains("context"));
	}

	@Test
	void decisionsHoldTheirInvariants() {
		assertThrows(IllegalArgumentException.class,
			() -> new IdentityDecision(false, true, Severity.NOTE, "m", "q", null));
		assertThrows(IllegalArgumentException.class,
			() -> new IdentityDecision(true, true, Severity.NOTE, "m", null, null));
		assertThrows(IllegalArgumentException.class,
			() -> new IdentityDecision(true, false, Severity.NOTE, "m", "q", null));
		assertThrows(IllegalArgumentException.class,
			() -> new IdentityDecision(false, false, Severity.WARNING, "m", null, PUBLISHED_DB));
		assertThrows(IllegalArgumentException.class, () -> new IdentityDecision(true, false,
			Severity.OK, "m", null, DatabaseIdentity.NEW_EMPTY));
		assertThrows(NullPointerException.class,
			() -> new IdentityDecision(true, false, null, "m", null, null));
		assertThrows(NullPointerException.class,
			() -> new IdentityDecision(true, false, Severity.OK, null, null, null));
	}

	// Rebuild vectors and the re-embed of differing rows

	private static final String REBUILD_QUESTION = "This server is not " + P + ". Re-embed " +
		"every stored function with it and record it as this database's custom model?";

	private static final String LEGACY_QUESTION = "This database has no recorded model, and " +
		SERVER + " is not " + P + ". Record this server's model as the database's custom " +
		"model? Choose this only if the same model built the database.";

	@Test
	void rebuildWithThePublishedModelRecordsPublished() {
		for (IdentityDecision d : new IdentityDecision[] {
			IdentityPolicy.forRebuild(published(), MANIFEST, InputRule.DEFAULT, SERVER, TODAY),
			IdentityPolicy.forReembed(published(), MANIFEST, InputRule.DEFAULT, SERVER, TODAY) }) {
			assertDecision(d, true, false, Severity.OK, SERVER_CAPITAL + " runs " + P + ".", null,
				Kind.PUBLISHED);
			assertEquals(P, d.toRecord().modelId());
			assertRecordedToday(d.toRecord());
		}
	}

	@Test
	void rebuildWithAnotherModelAsksItsOwnQuestion() {
		IdentityDecision rebuild =
			IdentityPolicy.forRebuild(different(), MANIFEST, InputRule.DEFAULT, SERVER, TODAY);
		assertDecision(rebuild, true, true, Severity.NOTE, SERVER_CAPITAL + " is not " + P + ".",
			REBUILD_QUESTION, Kind.CUSTOM);
		assertArrayEquals(OTHER_VECTORS, rebuild.toRecord().customVectors());
		IdentityDecision reembed =
			IdentityPolicy.forReembed(different(), MANIFEST, InputRule.DEFAULT, SERVER, TODAY);
		assertDecision(reembed, true, true, Severity.NOTE, SERVER_CAPITAL + " is not " + P + ".",
			LEGACY_QUESTION, Kind.CUSTOM);
	}

	@Test
	void rebuildQuestionCarriesTheContextWarning() {
		IdentityDecision d = IdentityPolicy.forRebuild(different(OTHER_VECTORS,
			OptionalInt.of(4096)), MANIFEST, InputRule.DEFAULT, SERVER, TODAY);
		assertTrue(d.consentQuestion().startsWith(REBUILD_QUESTION), d.consentQuestion());
		assertTrue(d.consentQuestion().contains("context of 4096 tokens"), d.consentQuestion());
		assertTrue(d.message().contains("context of 4096 tokens"), d.message());
	}

	@Test
	void rebuildIsRefusedOnAFailedCheckUnrecordableVectorsOrNoManifest() {
		assertDecision(
			IdentityPolicy.forRebuild(checkFailed(), MANIFEST, InputRule.DEFAULT, SERVER, TODAY),
			false, false, Severity.WARNING, "Could not verify the model of " + SERVER +
				": HTTP 503 Service Unavailable. Nothing was re-embedded. Try again once the " +
				"check succeeds.",
			null, null);
		float[][] zero = new float[PROBES][DIM];
		assertDecision(IdentityPolicy.forReembed(different(zero, OptionalInt.empty()), MANIFEST,
			InputRule.DEFAULT, SERVER, TODAY), false, false, Severity.WARNING,
			SERVER_CAPITAL + " is not " + P + ", and its probe vectors cannot be recorded as a " +
				"custom model (probe vector 0 is all zero). Nothing was re-embedded.",
			null, null);
		IdentityDecision none =
			IdentityPolicy.forRebuild(published(), null, InputRule.DEFAULT, SERVER, TODAY);
		assertFalse(none.addAllowed());
		assertTrue(none.message().contains("no usable fingerprint manifest"), none.message());
	}
}
