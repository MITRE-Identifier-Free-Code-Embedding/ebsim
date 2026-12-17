package ghidra.features.bsim.embedding;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JButton;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer;
import ghidra.features.bsim.embedding.identity.FingerprintManifest;
import ghidra.features.bsim.embedding.identity.FingerprintResult;
import ghidra.features.bsim.embedding.identity.IdentityTestSupport;
import ghidra.features.bsim.embedding.model.EmbeddingServerMetadata;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.ui.ApiKeyStore;
import ghidra.features.bsim.embedding.ui.CheckOutcomeGate;
import ghidra.features.bsim.embedding.ui.MemoryPreferences;
import ghidra.features.bsim.embedding.ui.ServerCheckStatus;
import ghidra.features.bsim.embedding.ui.ServerConnectionPanel;

class DatabaseConnectionChecksTest {
	private static final String ALIAS = "bsim-code-embed";
	private static final int DIMENSION = 4;

	@BeforeEach
	void installManifest(@TempDir Path root) {
		IdentityTestSupport.useSyntheticManifest(root, DIMENSION);
	}

	@AfterEach
	void resetManifest() {
		IdentityTestSupport.reset();
	}

	@Test
	void identifyServerUsesSelectedAliasAndFingerprint() throws Exception {
		try (var server = FakeEmbeddingServer.start()) {
			server.modelsListed(List.of("another-model", ALIAS));
			var manifest = FingerprintManifest.shipped();
			float[][] vectors = manifest.vectors();
			var probes = new HashMap<String, float[]>();
			for (int i = 0; i < vectors.length; i++) {
				probes.put(manifest.probes().get(i), vectors[i]);
			}
			server.vectorFor(text -> probes.getOrDefault(text, vectors[0]));

			var result = DatabaseConnectionChecks.identifyServer(server.address(), ALIAS,
				ServerAuth.none());

			assertEquals(ALIAS, result.metadata().modelId());
			assertEquals(DIMENSION, result.metadata().dimension());
			assertEquals(ALIAS, result.provider().modelId());
			assertEquals(manifest, result.manifest());
			assertEquals(FingerprintResult.Verdict.PUBLISHED, result.fingerprint().verdict());
			var requests = server.embeddingRequests();
			assertEquals(2, requests.size());
			assertEquals(ALIAS, requests.get(0).get("model").getAsString());
			assertEquals(ALIAS, requests.get(1).get("model").getAsString());
			assertEquals(manifest.probes(), FakeEmbeddingServer.inputs(requests.get(1)));

			var repeated = DatabaseConnectionChecks.identifyServer(server.address(), ALIAS,
				ServerAuth.none());
			assertEquals(FingerprintResult.Verdict.PUBLISHED, repeated.fingerprint().verdict());
			assertEquals(3, server.embeddingRequests().size(), "Reuse the valid fingerprint");
		}
	}

	@Test
	void discoveryCanSucceedWhileFingerprintFails() throws Exception {
		try (var server = FakeEmbeddingServer.start()) {
			server.modelsListed(List.of(ALIAS));
			server.embeddingsReply((auth, request) ->
				FakeEmbeddingServer.inputs(request).size() > 1 ?
					new FakeEmbeddingServer.Reply(400, "{}") : null);

			var discovered = DatabaseConnectionChecks.identifyServer(server.address(), ALIAS,
				ServerAuth.none());

			assertEquals(ALIAS, discovered.metadata().modelId());
			assertEquals(DIMENSION, discovered.metadata().dimension());
			assertNotNull(discovered.manifest());
			assertEquals(FingerprintResult.Verdict.CHECK_FAILED, discovered.fingerprint().verdict());
			assertTrue(ServerCheckStatus.success(discovered.metadata(), discovered.fingerprint())
				.contains("Identity: not checked"));
		}
	}

	@Test
	void cancelledRemoteWorkerSkipsPublicationAndRestoresControls() throws Exception {
		String address = "http://server.example";
		var manifest = FingerprintManifest.shipped();
		var checked = new DatabaseConnectionChecks.RemoteResult(
			new EmbeddingServerMetadata(address, ALIAS, DIMENSION),
			new ModelServerEmbeddingProvider(address, ALIAS, DIMENSION, ServerAuth.none()),
			manifest, new FingerprintResult(FingerprintResult.Verdict.PUBLISHED, 1, "test", null,
				manifest.vectors()));
		var started = new CountDownLatch(1);
		var release = new CountDownLatch(1);
		var returned = new CountDownLatch(1);
		var restored = new CountDownLatch(2);
		var published = new AtomicBoolean();
		var setup = new FutureTask<>(() -> {
			var store = new ApiKeyStore(new MemoryPreferences());
			var connection = new ServerConnectionPanel(store, () -> address);
			var status = new JTextArea();
			var checkButton = new JButton();
			var okButton = new JButton();
			var buttons = List.of(checkButton, okButton);
			for (JButton button : buttons) {
				button.addPropertyChangeListener("enabled", event -> {
					if (Boolean.TRUE.equals(event.getNewValue())) {
						restored.countDown();
					}
				});
			}
			var worker = DatabaseConnectionChecks.runRemote(null,
				new CheckOutcomeGate(() -> true, () -> address), status, connection, buttons,
				address, connection.snapshot(), () -> {
					started.countDown();
					try {
						assertTrue(release.await(5, TimeUnit.SECONDS));
						return checked;
					}
					finally {
						returned.countDown();
					}
				}, result -> published.set(true), false);
			assertTrue(buttons.stream().noneMatch(JButton::isEnabled));
			assertEquals(ServerCheckStatus.CHECKING, status.getText());
			return new CancelledCheck(() -> {
				store.useForSession(URI.create(address), "replacement");
				assertTrue(worker.cancel(false));
			}, () -> {
				assertTrue(buttons.stream().allMatch(JButton::isEnabled));
				assertEquals(ServerCheckStatus.CHECKING, status.getText());
				assertFalse(published.get());
			});
		});
		try {
			SwingUtilities.invokeAndWait(setup);
			var check = setup.get();
			assertTrue(started.await(5, TimeUnit.SECONDS));
			SwingUtilities.invokeAndWait(check.cancel());
			release.countDown();
			assertTrue(returned.await(5, TimeUnit.SECONDS));
			assertTrue(restored.await(5, TimeUnit.SECONDS));
			SwingUtilities.invokeAndWait(check.assertNoPublication());
		}
		finally {
			release.countDown();
		}
	}

	@Test
	void retryProbesAgainAfterDiscoveryAndFingerprintDisagree() throws Exception {
		try (var server = FakeEmbeddingServer.start()) {
			server.modelsListed(List.of(ALIAS));
			var manifest = FingerprintManifest.shipped();
			var probes = new HashMap<String, float[]>();
			float[][] vectors = manifest.vectors();
			for (int i = 0; i < vectors.length; i++) {
				probes.put(manifest.probes().get(i), vectors[i]);
			}
			server.vectorFor(text -> probes.containsKey(text) ? new float[] { 1, 0 } : vectors[0]);
			var published = new AtomicBoolean();
			var status = new JTextArea();
			checkRemote(server, status, published);
			SwingUtilities.invokeAndWait(() -> {
				assertFalse(published.get());
				assertTrue(status.getText().contains("discovery returned 4 dimensions"));
				assertTrue(status.getText().contains("fingerprint returned 2"));
			});

			server.vectorFor(text -> probes.getOrDefault(text, vectors[0]));
			checkRemote(server, status, published);
			assertTrue(published.get(), "The corrected server should pass the second check");
			var requests = server.embeddingRequests();
			assertEquals(4, requests.size());
			assertEquals(manifest.probes(), FakeEmbeddingServer.inputs(requests.get(3)));
		}
	}

	private static void checkRemote(FakeEmbeddingServer server, JTextArea status,
			AtomicBoolean published) throws Exception {
		var restored = new CountDownLatch(1);
		SwingUtilities.invokeAndWait(() -> {
			var address = server.address();
			var connection = new ServerConnectionPanel(
				new ApiKeyStore(new MemoryPreferences()), () -> address, false);
			DatabaseConnectionChecks.runRemote(null, new CheckOutcomeGate(() -> true, () -> address),
				status, connection, List.of(checkCompletionButton(restored)), address,
				connection.snapshot(),
				() -> DatabaseConnectionChecks.identifyServer(address, ALIAS, ServerAuth.none()),
				result -> published.set(true), false);
		});
		assertTrue(restored.await(5, TimeUnit.SECONDS));
	}

	@Test
	void connectionEditReturningToSameAddressSuppressesLateStatusAndErrors() throws Exception {
		String original = "http://server.example";
		var manifest = FingerprintManifest.shipped();
		var result = new DatabaseConnectionChecks.RemoteResult(
			new EmbeddingServerMetadata(original, ALIAS, DIMENSION),
			new ModelServerEmbeddingProvider(original, ALIAS, DIMENSION, ServerAuth.none()),
			manifest, new FingerprintResult(FingerprintResult.Verdict.PUBLISHED, 1, "test", null,
				manifest.vectors()));
		for (boolean failed : new boolean[] { false, true }) {
			var address = new AtomicReference<>(original);
			var started = new CountDownLatch(1);
			var release = new CountDownLatch(1);
			var restored = new CountDownLatch(1);
			var published = new AtomicBoolean();
			var status = new JTextArea();
			var gate = new CheckOutcomeGate(() -> true, address::get);
			try {
				SwingUtilities.invokeAndWait(() -> {
					var connection = new ServerConnectionPanel(
						new ApiKeyStore(new MemoryPreferences()), address::get, false);
					DatabaseConnectionChecks.runRemote(null, gate, status, connection,
						List.of(checkCompletionButton(restored)), original, connection.snapshot(), () -> {
							started.countDown();
							assertTrue(release.await(5, TimeUnit.SECONDS));
							if (failed) {
								throw new IOException("stale failure");
							}
							return result;
						}, checked -> published.set(true), false);
				});
				assertTrue(started.await(5, TimeUnit.SECONDS));
				SwingUtilities.invokeAndWait(() -> {
					address.set("http://changed.example");
					gate.cancel();
					address.set(original);
					status.setText("Connection changed.");
				});
				release.countDown();
				assertTrue(restored.await(5, TimeUnit.SECONDS));
				SwingUtilities.invokeAndWait(() -> {
					assertEquals("Connection changed.", status.getText());
					assertFalse(published.get());
				});
			}
			finally {
				release.countDown();
			}
		}
	}

	private static JButton checkCompletionButton(CountDownLatch restored) {
		var button = new JButton();
		button.addPropertyChangeListener("enabled", event -> {
			if (Boolean.TRUE.equals(event.getNewValue())) {
				restored.countDown();
			}
		});
		return button;
	}

	private record CancelledCheck(Runnable cancel, Runnable assertNoPublication) {}
}
