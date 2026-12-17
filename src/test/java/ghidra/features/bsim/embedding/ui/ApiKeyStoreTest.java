package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.net.http.HttpRequest;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.model.ServerAuth.AuthSettings;

class ApiKeyStoreTest {

	/** A variable no environment sets, so a developer's own key cannot change results. */
	private static final String UNSET_VAR = "EBSIM_TEST_UNSET_VAR";
	private static final URI A = URI.create("https://gateway.example:8443/llm/v1/models");
	private static final URI B = URI.create("http://127.0.0.1:8011/v1/models");

	private final MemoryPreferences node = new MemoryPreferences();
	private final ApiKeyStore store = new ApiKeyStore(node);

	@AfterEach
	void restoreLookup() {
		ServerAuth.setLookup(null);
	}

	@Test
	void unknownServerHasNoSettings() {
		AuthSettings settings = store.settingsFor(A);
		assertEquals("", settings.envVarName());
		assertNull(settings.savedKey());
		assertFalse(store.hasSavedKey(A));
		assertEquals(ServerAuth.DEFAULT_ENV_VAR, store.envVarNameFor(A));
	}

	@Test
	void saveAndReadBackPerOrigin() {
		store.save(A, "TEAM_KEY", "  k+y/z=\n");
		AuthSettings settings = store.settingsFor(A);
		assertEquals("TEAM_KEY", settings.envVarName());
		assertEquals("k+y/z=", settings.savedKey());
		assertTrue(store.hasSavedKey(A));
		assertEquals("TEAM_KEY", store.envVarNameFor(A));
		assertEquals("k+y/z=", new ApiKeyStore(node).settingsFor(A).savedKey());
	}

	@Test
	void defaultVariableNameIsNotStored() {
		store.save(B, ServerAuth.DEFAULT_ENV_VAR, "");
		assertTrue(node.values().isEmpty(), node.values().toString());
		assertEquals("", store.settingsFor(B).envVarName());
		store.save(B, "TEAM_KEY", "");
		assertEquals(1, node.values().size());
		store.save(B, " " + ServerAuth.DEFAULT_ENV_VAR + " ", "");
		assertTrue(node.values().isEmpty(), node.values().toString());
		assertEquals(ServerAuth.DEFAULT_ENV_VAR, store.envVarNameFor(B));
		store.apply(B, ServerAuth.DEFAULT_ENV_VAR, "typed", false);
		assertTrue(node.values().isEmpty(), node.values().toString());
	}

	@Test
	void twoOriginsAreIndependent() {
		store.save(A, "TEAM_KEY", "a-key");
		store.save(B, "", "b-key");
		assertEquals("a-key", store.settingsFor(A).savedKey());
		assertEquals("b-key", store.settingsFor(B).savedKey());
		assertEquals("", store.settingsFor(B).envVarName());
		store.clear(A);
		assertNull(store.settingsFor(A).savedKey());
		assertEquals("b-key", store.settingsFor(B).savedKey());
	}

	@Test
	void blankKeyClearsTheSavedKeyButKeepsTheVariableName() {
		store.save(A, "TEAM_KEY", "a-key");
		store.save(A, "TEAM_KEY", "  ");
		assertNull(store.settingsFor(A).savedKey());
		assertFalse(store.hasSavedKey(A));
		assertEquals("TEAM_KEY", store.settingsFor(A).envVarName());
	}

	@Test
	void pathIsIgnored() {
		store.save(URI.create("https://gateway.example:8443/llm/v1"), "", "a-key");
		assertEquals("a-key",
			store.settingsFor(URI.create("https://GATEWAY.example:8443/other/v1/models"))
					.savedKey());
		assertNull(store.settingsFor(URI.create("http://gateway.example:8443/llm/v1"))
				.savedKey());
	}

	@Test
	void clearRemovesEverythingForTheOrigin() {
		store.save(A, "TEAM_KEY", "a-key");
		store.useForSession(A, "session-key");
		store.clear(A);
		assertEquals("", store.settingsFor(A).envVarName());
		assertNull(store.settingsFor(A).savedKey());
		assertTrue(node.values().isEmpty(), node.values().toString());
	}

	@Test
	void badVariableNameIsRejectedWithoutEchoingIt() {
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
			() -> store.save(A, "bad name;rm", "a-key"));
		assertFalse(e.getMessage().contains("bad name"), e.getMessage());
		assertTrue(node.values().isEmpty());
	}

	@Test
	void preferenceKeysNeverContainTheKey() {
		store.save(A, "TEAM_KEY", "a-key");
		for (String name : node.values().keySet()) {
			assertFalse(name.contains("a-key"), name);
			assertTrue(name.length() <= java.util.prefs.Preferences.MAX_KEY_LENGTH, name);
		}
	}

	@Test
	void sessionKeyIsUsedButNeverPersisted() {
		store.useForSession(A, "session-key");
		assertEquals("session-key", store.settingsFor(A).savedKey());
		assertFalse(store.hasSavedKey(A));
		assertFalse(node.values().containsValue("session-key"));
		assertNull(new ApiKeyStore(node).settingsFor(A).savedKey());
	}

	@Test
	void applyWithSaveStoresTheTypedKey() {
		store.apply(A, "TEAM_KEY", " typed ", true);
		assertTrue(store.hasSavedKey(A));
		assertEquals("typed", store.settingsFor(A).savedKey());
		assertEquals("TEAM_KEY", store.settingsFor(A).envVarName());
	}

	@Test
	void applyWithoutSaveKeepsTheTypedKeyForThisSessionOnly() {
		store.save(A, "", "old");
		store.apply(A, "TEAM_KEY", "typed", false);
		assertFalse(store.hasSavedKey(A));
		assertFalse(node.values().containsValue("old"));
		assertFalse(node.values().containsValue("typed"));
		assertEquals("typed", store.settingsFor(A).savedKey());
		assertEquals("TEAM_KEY", store.settingsFor(A).envVarName());
	}

	@Test
	void applyWithBlankKeyKeepsTheCurrentKey() {
		store.save(A, "", "old");
		store.apply(A, "", "", true);
		assertEquals("old", store.settingsFor(A).savedKey());
		assertTrue(store.hasSavedKey(A));
		store.apply(A, "", "", false);
		assertFalse(store.hasSavedKey(A));
		assertEquals("old", store.settingsFor(A).savedKey());
	}

	@Test
	void pendingSettingsHaveNoSideEffects() {
		store.save(A, "", "old");
		AuthSettings typed = store.pending(A, "TEAM_KEY", "typed");
		assertEquals("TEAM_KEY", typed.envVarName());
		assertEquals("typed", typed.savedKey());
		assertEquals("old", store.pending(A, "", " ").savedKey());
		assertEquals("old", store.settingsFor(A).savedKey());
		assertEquals("", store.settingsFor(A).envVarName());
	}

	@Test
	void pendingTreatsTheDefaultVariableNameAsNotConfigured() {
		assertEquals("", store.pending(A, ServerAuth.DEFAULT_ENV_VAR, "").envVarName());
		assertEquals("", store.pending(A, " " + ServerAuth.DEFAULT_ENV_VAR + " ", "")
				.envVarName());
		// Test server and OK must not send the default variable where the stored settings would
		// not: the dialog's prefilled default name is not an explicit choice.
		URI plainRemote = URI.create("http://gpu.example:8000/v1/models");
		AuthSettings pending = store.pending(plainRemote, ServerAuth.DEFAULT_ENV_VAR, "");
		assertFalse(ServerAuth.resolve(plainRemote,
			name -> ServerAuth.DEFAULT_ENV_VAR.equals(name) ? "fromenv" : null, pending)
				.present());
		assertEquals(store.settingsFor(plainRemote), pending);
	}

	@Test
	void installedLookupFeedsEveryProviderForThatServer() {
		store.save(A, UNSET_VAR, "a-key");
		store.installAsLookup();
		ServerAuth auth = ServerAuth.forServer(URI.create("https://gateway.example:8443/x"));
		assertTrue(auth.present());
		assertEquals(UNSET_VAR, auth.envVarName());
		assertEquals("Bearer a-key", header(auth));
		ServerAuth other = ServerAuth.forServer(URI.create("http://other.example:9/v1"));
		assertEquals(ServerAuth.DEFAULT_ENV_VAR, other.envVarName());
	}

	@Test
	void headlessRunInsideTheGuiLeavesTheInstalledLookupToOtherThreads() throws Exception {
		store.save(A, UNSET_VAR, "a-key");
		store.installAsLookup();
		assertEquals("TEAM_KEY", ServerAuth.callWithApiKeyEnv("TEAM_KEY", () -> {
			assertEquals("Bearer a-key",
				header(java.util.concurrent.CompletableFuture
						.supplyAsync(() -> ServerAuth.forServer(A))
						.get()));
			return ServerAuth.forServer(A).envVarName();
		}));
		assertEquals("Bearer a-key", header(ServerAuth.forServer(A)));
	}

	private static final java.util.List<String> BAD_KEYS =
		java.util.List.of("k\u201Cy", "line1\nline2", "x".repeat(9000));

	@Test
	void unusableTypedKeysAreRejectedWithoutEchoAndNothingIsWritten() {
		store.save(A, "TEAM_KEY", "good");
		for (String bad : BAD_KEYS) {
			for (org.junit.jupiter.api.function.Executable call : java.util.List.<
					org.junit.jupiter.api.function.Executable> of(
						() -> store.save(A, "TEAM_KEY", bad),
						() -> store.apply(A, "TEAM_KEY", bad, true),
						() -> store.apply(A, "TEAM_KEY", bad, false),
						() -> store.useForSession(A, bad),
						() -> store.pending(A, "TEAM_KEY", bad))) {
				IllegalArgumentException e = assertThrows(IllegalArgumentException.class, call);
				assertFalse(e.getMessage().contains(bad), "leaked " + bad.length());
				assertNull(e.getCause());
				assertTrue(e.getMessage().contains("typed key"), e.getMessage());
			}
			assertEquals("good", store.settingsFor(A).savedKey());
			assertFalse(node.values().containsValue(bad));
		}
	}

	@Test
	void overlongVariableNameIsRejected() {
		assertThrows(IllegalArgumentException.class, () -> store.save(A, "A".repeat(9000), ""));
		assertTrue(node.values().isEmpty());
	}

	@Test
	void sameValueActionsAndChangeBackInvalidateCheckedSettings() {
		for (java.util.function.Consumer<ApiKeyStore> mutation : java.util.List.<
				java.util.function.Consumer<ApiKeyStore>>of(
				st -> st.save(A, "TEAM_KEY", "original"),
				st -> {
					st.clear(A);
					st.save(A, "TEAM_KEY", "original");
				},
				st -> st.useForSession(A, "original"),
				st -> st.apply(A, "TEAM_KEY", "original", true))) {
			store.save(A, "TEAM_KEY", "original");
			ApiKeyStore.CheckedSettings checked = store.capture(A, "TEAM_KEY", "");
			mutation.accept(store);
			assertFalse(checked.isCurrent());
			assertFalse(checked.applyTo(A, true));
			assertEquals("original", store.settingsFor(A).savedKey());
		}
	}

	@Test
	void repeatedClearInvalidatesEvenWhenThereWasNoKey() {
		store.clear(A);
		ApiKeyStore.CheckedSettings checked = store.capture(A, "", "typed");
		store.clear(A);
		assertFalse(checked.applyTo(A, true));
		assertNull(store.settingsFor(A).savedKey());
		assertTrue(node.values().isEmpty());
	}

	@Test
	void unrelatedOriginDoesNotInvalidateAndUnchangedCaptureAppliesExactSettings() {
		store.useForSession(A, "original");
		ApiKeyStore.CheckedSettings checked = store.capture(A, " TEAM_KEY ", "");
		store.save(B, "OTHER_KEY", "other");
		assertTrue(checked.isCurrent());
		assertTrue(checked.applyTo(A, true));
		assertEquals(new AuthSettings("TEAM_KEY", "original"), store.settingsFor(A));
		assertTrue(store.hasSavedKey(A));
		assertFalse(checked.applyTo(A, false), "a checked token is consumed by acceptance");
		assertEquals("other", store.settingsFor(B).savedKey());
	}

	@Test
	void checkedSettingsCannotBeUsedForAnotherOrigin() {
		ApiKeyStore.CheckedSettings checked = store.capture(A, "", "typed");
		assertThrows(IllegalArgumentException.class, () -> checked.settingsFor(B));
		assertThrows(IllegalArgumentException.class, () -> checked.applyTo(B, true));
		assertNull(store.settingsFor(B).savedKey());
		assertTrue(checked.isCurrent());
	}

	@Test
	void concurrentForgetAlwaysWinsOverAnOlderConditionalApply() throws Exception {
		java.util.concurrent.ExecutorService executor =
			java.util.concurrent.Executors.newFixedThreadPool(2);
		try {
			for (boolean save : new boolean[] { false, true }) {
				for (int i = 0; i < 25; i++) {
					ApiKeyStore.CheckedSettings checked = store.capture(A, "TEAM_KEY", "typed");
					java.util.concurrent.CyclicBarrier start = new java.util.concurrent.CyclicBarrier(2);
					java.util.concurrent.Future<Boolean> accepted = executor.submit(() -> {
						start.await();
						return checked.applyTo(A, save);
					});
					java.util.concurrent.Future<?> forgotten = executor.submit(() -> {
						start.await();
						store.clear(A);
						return null;
					});
					accepted.get(5, java.util.concurrent.TimeUnit.SECONDS);
					forgotten.get(5, java.util.concurrent.TimeUnit.SECONDS);
					assertNull(store.settingsFor(A).savedKey(), "concurrent Forget must win");
					assertFalse(store.hasSavedKey(A));
					assertTrue(node.values().isEmpty());
				}
			}
		}
		finally {
			executor.shutdownNow();
		}
	}

	private static String header(ServerAuth auth) {
		HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://h/"));
		auth.apply(b);
		return b.build().headers().firstValue("Authorization").orElse(null);
	}
}
