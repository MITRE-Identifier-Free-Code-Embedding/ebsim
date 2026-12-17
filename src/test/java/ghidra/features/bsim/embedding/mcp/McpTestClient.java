package ghidra.features.bsim.embedding.mcp;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpClientTransport;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Tiny MCP SDK client helper used only by integration tests to connect to an
 * embedded {@link EbsimMcpServer} over streamable HTTP, list its tools, and
 * call them.
 */
final class McpTestClient {

	private McpTestClient() {
	}

	static List<String> listToolNames(String mcpUrl) throws Exception {
		McpClientTransport transport = HttpClientStreamableHttpTransport.builder(mcpUrl).build();
		McpSyncClient client = McpClient.sync(transport)
				.clientInfo(new McpSchema.Implementation("ebsim-mcp-test-client", "test"))
				.requestTimeout(Duration.ofSeconds(10))
				.build();
		try {
			client.initialize();
			McpSchema.ListToolsResult result = client.listTools();
			return result.tools().stream().map(McpSchema.Tool::name).toList();
		}
		finally {
			client.closeGracefully();
		}
	}

	static McpSchema.CallToolResult callTool(String mcpUrl, String toolName,
			Map<String, Object> args) throws Exception {
		McpClientTransport transport = HttpClientStreamableHttpTransport.builder(mcpUrl).build();
		McpSyncClient client = McpClient.sync(transport)
				.clientInfo(new McpSchema.Implementation("ebsim-mcp-test-client", "test"))
				.requestTimeout(Duration.ofSeconds(10))
				.build();
		try {
			client.initialize();
			return client.callTool(new McpSchema.CallToolRequest(toolName, args));
		}
		finally {
			client.closeGracefully();
		}
	}

	static String firstText(McpSchema.CallToolResult result) {
		for (McpSchema.Content content : result.content()) {
			if (content instanceof McpSchema.TextContent textContent) {
				return textContent.text();
			}
		}
		throw new AssertionError("No text content in result: " + result);
	}
}
