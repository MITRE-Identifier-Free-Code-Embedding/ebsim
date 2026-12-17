package ghidra.features.bsim.embedding.mcp.tools;

import io.modelcontextprotocol.spec.McpSchema;

/**
 * Test helper extracting the first text content out of an MCP
 * {@link McpSchema.CallToolResult}.
 */
final class McpText {
	private McpText() {
	}

	static String first(McpSchema.CallToolResult result) {
		for (McpSchema.Content content : result.content()) {
			if (content instanceof McpSchema.TextContent textContent) {
				return textContent.text();
			}
		}
		throw new AssertionError("No text content in result: " + result);
	}
}
