package ghidra.features.bsim.embedding.mcp.tools;

import java.io.IOException;

import ghidra.features.bsim.embedding.headless.HeadlessResultWriter;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Package-private helper serializing a tool failure the same way
 * {@link HeadlessResultWriter#writeError} serializes an
 * {@code EmbeddingBsimHeadless} command failure, so a tool's error output has
 * the same structured {@code {recordType, command, message, exceptionClass}}
 * shape as its success output. A server check failure also carries the optional
 * {@code stage} and {@code verify} fields.
 */
final class ToolErrors {
	private ToolErrors() {
	}

	static McpSchema.CallToolResult result(String command, Exception cause) {
		try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
			String json = writer.writeError(command, cause);
			return McpSchema.CallToolResult.builder().isError(true).addTextContent(json).build();
		}
		catch (IOException ioException) {
			return McpSchema.CallToolResult.builder()
					.isError(true)
					.addTextContent(command + " failed: " + cause.getMessage())
					.build();
		}
	}
}
