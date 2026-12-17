package ghidra.features.bsim.embedding.mcp;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import ghidra.program.model.listing.Program;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Registry and dispatcher for {@link EbsimMcpTool}s exposed by the embedded
 * EBSim MCP server. In read-only mode, tools that are not read-only are
 * rejected at registration time so they never appear in {@link #listTools()}
 * or become callable.
 */
public final class EbsimMcpBackend {
	private final boolean readOnlyMode;
	private final Map<String, EbsimMcpTool> tools = new ConcurrentHashMap<>();

	public EbsimMcpBackend(boolean readOnlyMode) {
		this.readOnlyMode = readOnlyMode;
	}

	public void register(EbsimMcpTool tool) {
		if (readOnlyMode && !tool.isReadOnly()) {
			return;
		}
		tools.put(tool.name(), tool);
	}

	public List<McpSchema.Tool> listTools() {
		List<McpSchema.Tool> result = new ArrayList<>();
		for (EbsimMcpTool tool : tools.values()) {
			result.add(McpSchema.Tool.builder()
					.name(tool.name())
					.description(tool.description())
					.inputSchema(tool.inputSchema())
					.build());
		}
		return result;
	}

	public McpSchema.CallToolResult call(String name, Map<String, Object> args, Program program) {
		EbsimMcpTool tool = tools.get(name);
		if (tool == null) {
			return McpSchema.CallToolResult.builder()
					.isError(true)
					.addTextContent("Unknown tool: " + name)
					.build();
		}
		try {
			return tool.execute(args == null ? Map.of() : args, program);
		}
		catch (Exception e) {
			return McpSchema.CallToolResult.builder()
					.isError(true)
					.addTextContent(name + " failed: " + e.getMessage())
					.build();
		}
	}
}
