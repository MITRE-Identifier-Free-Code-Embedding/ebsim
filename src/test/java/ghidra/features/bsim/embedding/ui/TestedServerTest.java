package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import ghidra.features.bsim.embedding.model.EmbeddingServerMetadata;
import ghidra.features.bsim.embedding.model.ServerAuth.AuthSettings;
import org.junit.jupiter.api.Test;

class TestedServerTest {

	private static final EmbeddingServerMetadata METADATA =
		new EmbeddingServerMetadata("http://127.0.0.1:8011/v1/models", "m1", 1024);
	private static final AuthSettings NO_KEY = new AuthSettings("", null);
	private static final AuthSettings KEY = new AuthSettings("MY_KEY", "secret");

	@Test
	void originActionInvalidatesTestReuseEvenAfterChangeBack() {
		java.net.URI uri = java.net.URI.create(METADATA.serverAddress());
		ApiKeyStore store = new ApiKeyStore(new MemoryPreferences());
		ServerConnectionPanel panel = new ServerConnectionPanel(store, METADATA::serverAddress);
		panel.keyField().setText("secret");
		ServerConnectionPanel.Snapshot snapshot = panel.snapshot();
		var tested = new TestedServer<EmbeddingServerMetadata>(metadata -> metadata);
		assertTrue(tested.remember(METADATA.serverAddress(), snapshot, METADATA));
		assertSame(METADATA, tested.resultFor(METADATA.serverAddress(), "",
			snapshot.pendingSettings(uri)));
		store.clear(java.net.URI.create("http://unrelated.example:9"));
		assertSame(METADATA, tested.resultFor(METADATA.serverAddress(), "",
			snapshot.pendingSettings(uri)));
		panel.forgetKey();
		assertNull(tested.resultFor(METADATA.serverAddress(), "", snapshot.pendingSettings(uri)));
		assertFalse(tested.remember(METADATA.serverAddress(), snapshot, METADATA));
		panel.keyField().setText("secret");
		ServerConnectionPanel.Snapshot retry = panel.snapshot();
		assertNull(tested.resultFor(METADATA.serverAddress(), "", retry.pendingSettings(uri)));
		assertTrue(tested.remember(METADATA.serverAddress(), retry, METADATA));
		assertSame(METADATA, tested.resultFor(METADATA.serverAddress(), "", retry.pendingSettings(uri)));
	}

	@Test
	void nothingIsReusableBeforeASuccessfulTest() {
		assertNull(new TestedServer<EmbeddingServerMetadata>(metadata -> metadata).resultFor("http://a:1", "", NO_KEY));
	}

	@Test
	void successfulTestIsReusedForTheSameAddress() {
		var tested = new TestedServer<EmbeddingServerMetadata>(metadata -> metadata);
		tested.remember("http://a:1", NO_KEY, METADATA);
		assertSame(METADATA, tested.resultFor(" http://a:1 ", "", NO_KEY));
	}

	@Test
	void successfulTestIsNotReusedForAnotherAddress() {
		var tested = new TestedServer<EmbeddingServerMetadata>(metadata -> metadata);
		tested.remember("http://a:1", NO_KEY, METADATA);
		assertNull(tested.resultFor("http://a:2", "", NO_KEY));
	}

	@Test
	void forgetDropsTheTestedResult() {
		var tested = new TestedServer<EmbeddingServerMetadata>(metadata -> metadata);
		tested.remember("http://a:1", NO_KEY, METADATA);
		tested.forget();
		assertNull(tested.resultFor("http://a:1", "", NO_KEY));
	}

	@Test
	void successfulTestIsReusedForTheModelItVerified() {
		var tested = new TestedServer<EmbeddingServerMetadata>(metadata -> metadata);
		tested.remember("http://a:1", NO_KEY, METADATA);
		assertSame(METADATA, tested.resultFor("http://a:1", " m1 ", NO_KEY));
	}

	@Test
	void successfulTestIsNotReusedOnceAnotherModelIsChosen() {
		var tested = new TestedServer<EmbeddingServerMetadata>(metadata -> metadata);
		tested.remember("http://a:1", NO_KEY, METADATA);
		assertNull(tested.resultFor("http://a:1", "m2", NO_KEY));
	}

	@Test
	void successfulTestIsNotReusedOnceTheKeySettingsChange() {
		var tested = new TestedServer<EmbeddingServerMetadata>(metadata -> metadata);
		tested.remember("http://a:1", KEY, METADATA);
		assertSame(METADATA, tested.resultFor("http://a:1", "", new AuthSettings("MY_KEY",
			"secret")));
		assertNull(tested.resultFor("http://a:1", "", NO_KEY));
		assertNull(tested.resultFor("http://a:1", "", new AuthSettings("MY_KEY", "other")));
		assertNull(tested.resultFor("http://a:1", "", new AuthSettings("OTHER", "secret")));
	}
}
