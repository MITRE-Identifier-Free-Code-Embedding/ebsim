package ghidra.features.bsim.embedding.mcp.tools;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.modelcontextprotocol.spec.McpSchema;

/**
 * Package-private helpers for building the {@link McpSchema.JsonSchema}
 * input schemas shared by the read-only EBSim MCP tools.
 */
final class ToolSchemas {
	private ToolSchemas() {
	}

	static McpSchema.JsonSchema objectSchema(Map<String, Object> properties, List<String> required) {
		return new McpSchema.JsonSchema("object", properties, required, false, null, null);
	}

	static Map<String, Object> property(String type, String description) {
		Map<String, Object> property = new LinkedHashMap<>();
		property.put("type", type);
		property.put("description", description);
		return property;
	}

	static Map<String, Object> property(String type, String description, Object defaultValue) {
		Map<String, Object> property = property(type, description);
		property.put("default", defaultValue);
		return property;
	}

	static Map<String, Object> enumProperty(String description, List<String> values, String defaultValue) {
		Map<String, Object> property = property("string", description, defaultValue);
		property.put("enum", values);
		return property;
	}
}
