package ghidra.features.bsim.embedding;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;

import javax.swing.JTextArea;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.NotRunningException;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;

class EmbeddingDecompilerHoverTest {
	@Test
	void absentStoreIsNotCacheableAndDismissesTheLoadingPanel() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var result = EmbeddingDecompilerHover.HoverMatchResult.noStore();
			assertFalse(result.hasStore());
			var panel = new javax.swing.JPanel();
			EmbeddingDecompilerHover.hideUnavailableHover(panel);
			assertFalse(panel.isVisible());
		});
	}

	@Test
	void stoppedEngineHoverFailureExpiresAfterThreeSeconds() {
		long now = 1;
		var stopped = EmbeddingDecompilerHover.HoverMatchResult.failed(new NotRunningException(), now);
		assertFalse(stopped.expired(now + Duration.ofSeconds(3).toNanos() - 1));
		assertTrue(stopped.expired(now + Duration.ofSeconds(3).toNanos()));
	}

	@Test
	void longFailureTextWrapsWithTheCompleteScrubbedEndpoint() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var provider = new ModelServerEmbeddingProvider("http://reader:secret@localhost",
				"model", 4, ServerAuth.none());
			String message = provider.redact("Could not embed functions using the embedding server at " +
				"http://reader:secret@localhost/" + "long-path".repeat(15) +
				"/v1/embeddings (ConnectException).");
			JTextArea text = assertInstanceOf(JTextArea.class,
				EmbeddingDecompilerHover.createHoverFailureText(message));
			assertEquals("Embedding hover search failed:\n" + message, text.getText());
			assertFalse(text.getText().contains("reader:secret"));
			text.setSize(text.getPreferredSize());
			assertTrue(text.getWidth() < 450);
			var tail = assertDoesNotThrow(() -> text.modelToView2D(text.getText().length() - 1));
			assertTrue(tail.getMaxX() <= text.getWidth(), tail.toString());
			assertTrue(tail.getMaxY() <= text.getHeight(), tail.toString());
			assertTrue(tail.getY() >= 2 * text.getFontMetrics(text.getFont()).getHeight(),
				"The long endpoint should occupy more than one line");
		});
	}
}
