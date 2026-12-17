package ghidra.features.bsim.embedding.mcp;

import java.util.Map;

import ghidra.program.model.listing.Program;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * A single MCP tool exposed by the embedded EBSim MCP server. Implementations
 * describe themselves for the MCP tool listing and perform their work when
 * invoked by {@link EbsimMcpBackend}.
 */
public interface EbsimMcpTool {
	String name();

	String description();

	McpSchema.JsonSchema inputSchema();

	McpSchema.CallToolResult execute(Map<String, Object> args, Program program);

	default boolean isReadOnly() {
		return true;
	}

	default boolean requiresProgram() {
		return false;
	}
}
