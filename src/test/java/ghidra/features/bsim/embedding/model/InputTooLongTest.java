package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider.EmbeddingHttpException;

/**
 * Which server rejections mean "this input is longer than the server's context": the exact
 * wordings of llama-server b12651 and vLLM 0.33.0, on HTTP 400 or 413.
 */
class InputTooLongTest {

	@Test
	void llamaCppAndVllmContextErrorsOn400Or413AreTooLong() {
		String[] bodies = {
			// llama-server: the context check, with its error type
			"{\"error\":{\"code\":400,\"message\":\"request (32768 tokens) exceeds the " +
				"available context size (32768 tokens), try increasing it\"," +
				"\"type\":\"exceed_context_size_error\"}}",
			"{\"error\":{\"type\":\"exceed_context_size_error\"}}",
			"request (40071 tokens) exceeds the available context size (32768 tokens)",
			// llama-server: the slot check
			"input (40071 tokens) is larger than the max context size (32768 tokens). skipping",
			// vLLM: the renderer's check
			"{\"object\":\"error\",\"message\":\"This model's maximum context length is " +
				"32768 tokens. However, your prompt contains 40001 input tokens, which exceeds " +
				"this limit even without any output tokens.\"}",
			// vLLM: the engine's check
			"The decoder prompt (length 40001) is longer than the maximum model length of " +
				"32768. Make sure that `max_model_len` is no smaller than the number of text " +
				"tokens.",
			// vLLM: the serving check
			"Input length (40001) exceeds model's maximum context length (32768).",
			"REQUEST (5 TOKENS) EXCEEDS THE AVAILABLE CONTEXT SIZE (4 TOKENS)" };
		for (int status : new int[] { 400, 413 }) {
			for (String body : bodies) {
				assertTrue(ModelServerEmbeddingProvider.isInputTooLong(http(status, body)),
					status + " " + body);
			}
		}
	}

	@Test
	void otherRejectionsAreNotTooLong() {
		for (String body : new String[] {
			"{\"error\":\"input must not be empty\"}",
			"request body too long",
			"model name too long",
			"Input is Too Long",
			"413 Request Entity Too Large",
			"input (40071 tokens) is too large to process. increase the physical batch size " +
				"(current batch size: 2048)",
			"set the maximum context length in the server configuration" }) {
			assertFalse(ModelServerEmbeddingProvider.isInputTooLong(http(400, body)), body);
			assertFalse(ModelServerEmbeddingProvider.isInputTooLong(http(413, body)), body);
		}
		assertFalse(ModelServerEmbeddingProvider
				.isInputTooLong(http(500, "exceed_context_size_error")));
		assertFalse(ModelServerEmbeddingProvider
				.isInputTooLong(http(422, "longer than the maximum model length of 32768")));
		assertFalse(ModelServerEmbeddingProvider.isInputTooLong(http(400, null)));
		assertFalse(ModelServerEmbeddingProvider
				.isInputTooLong(new IOException("exceed_context_size")));
	}

	private static EmbeddingHttpException http(int status, String body) {
		return new EmbeddingHttpException(status, "HTTP " + status, body);
	}
}
