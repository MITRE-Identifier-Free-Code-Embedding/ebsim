package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;

import ghidra.features.bsim.embedding.identity.FingerprintResult;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.model.EmbeddingServerMetadata;
import ghidra.features.bsim.embedding.model.ServerCheckException;
import java.util.List;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;

class ServerCheckStatusTest {

	@Test
	void checkingTextIsStable() {
		assertEquals("Checking the server...", ServerCheckStatus.CHECKING);
	}

	@Test
	void completedCheckClearsCheckingBeforeConfigurationCanBeRefused() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var status = new JTextArea(ServerCheckStatus.CHECKING);
			var metadata = new EmbeddingServerMetadata("http://127.0.0.1:8091", "other-model", 1024);
			var fingerprint = new FingerprintResult(Verdict.DIFFERENT, 0.1, "different", null, null);
			String expected = "Server OK: model other-model, dimension 1024\n" +
				"Identity: a different model, not BUSTA-IFCE-Qwen3-0.6B";
			ServerCheckStatus.showSuccess(status, metadata, fingerprint,
				() -> assertEquals(expected, status.getText()));
			assertEquals(expected, status.getText());
		});
	}

	@Test
	void successAddsIdentityLine() {
		var metadata = new EmbeddingServerMetadata("http://127.0.0.1:8011", "bsim-code-embed", 1024);
		String prefix = "Server OK: model bsim-code-embed, dimension 1024\nIdentity: ";
		assertEquals(prefix + "BUSTA-IFCE-Qwen3-0.6B", ServerCheckStatus.success(metadata,
			new FingerprintResult(Verdict.PUBLISHED, 1, "matched", null, null)));
		assertEquals(prefix + "a different model, not BUSTA-IFCE-Qwen3-0.6B",
			ServerCheckStatus.success(metadata,
				new FingerprintResult(Verdict.DIFFERENT, 0.1, "different", null, null)));
		assertEquals(prefix + "not checked (probe failed)", ServerCheckStatus.success(metadata,
			new FingerprintResult(Verdict.CHECK_FAILED, Double.NaN, "probe failed", null, null)));
	}

	@Test
	void serverCheckFailurePointsToDetails() {
		var e = new ServerCheckException(ServerCheckException.Stage.MODELS, "nope",
			List.of("curl x"), null);
		assertEquals("Server check failed (see details)", ServerCheckStatus.failure(e));
	}

	@Test
	void unexpectedFailureNeverPrintsNull() {
		assertEquals("Server check failed: IllegalStateException",
			ServerCheckStatus.unexpectedFailure(new IllegalStateException()));
		assertEquals("Server check failed: boom",
			ServerCheckStatus.unexpectedFailure(new IllegalStateException("boom")));
	}

	@Test
	void commandsLabelExplainsTheModelPlaceholder() {
		var withPlaceholder = new ServerCheckException(ServerCheckException.Stage.MODELS, "nope",
			List.of("curl a", "curl b -d '{\"model\":\"<model-id>\"}'"), null);
		assertEquals("Run these in a terminal to check the server by hand (replace <model-id> with"
			+ " an id the first command lists):", ServerCheckStatus.commandsLabel(withPlaceholder));
		var withModel = new ServerCheckException(ServerCheckException.Stage.EMBEDDINGS, "nope",
			List.of("curl a", "curl b -d '{\"model\":\"m1\"}'"), null);
		assertEquals("Run these in a terminal to check the server by hand:",
			ServerCheckStatus.commandsLabel(withModel));
	}

	@Test
	void chooseModelAsksForAPick() {
		assertEquals("The server lists 3 models: choose one under Model, then Test server or OK",
			ServerCheckStatus.chooseModel(3));
	}

	@Test
	void chooseModelUsesSingularForOne() {
		assertEquals("The server lists 1 model: choose it under Model, then Test server or OK",
			ServerCheckStatus.chooseModel(1));
	}
}
