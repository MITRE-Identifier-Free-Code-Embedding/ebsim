package ghidra.features.bsim.embedding.mcp.tools;

import java.util.Map;

/**
 * Package-private helpers for reading typed values out of the generic
 * {@code Map<String, Object>} arguments an MCP tool call is invoked with.
 */
final class ToolArgs {
	private ToolArgs() {
	}

	static String requireString(Map<String, Object> args, String key) {
		Object value = args.get(key);
		if (value == null) {
			throw new IllegalArgumentException("Missing required argument: " + key);
		}
		String text = String.valueOf(value).trim();
		if (text.isEmpty()) {
			throw new IllegalArgumentException("Argument " + key + " must not be blank");
		}
		return text;
	}

	static String optionalString(Map<String, Object> args, String key, String defaultValue) {
		Object value = args.get(key);
		if (value == null) {
			return defaultValue;
		}
		String text = String.valueOf(value).trim();
		return text.isEmpty() ? defaultValue : text;
	}

	static int optionalInt(Map<String, Object> args, String key, int defaultValue) {
		Object value = args.get(key);
		if (value == null) {
			return defaultValue;
		}
		if (value instanceof Number number) {
			return number.intValue();
		}
		try {
			return Integer.parseInt(String.valueOf(value).trim());
		}
		catch (NumberFormatException e) {
			throw new IllegalArgumentException("Argument " + key + " must be an integer", e);
		}
	}

	static double optionalDouble(Map<String, Object> args, String key, double defaultValue) {
		Object value = args.get(key);
		if (value == null) {
			return defaultValue;
		}
		if (value instanceof Number number) {
			return number.doubleValue();
		}
		try {
			return Double.parseDouble(String.valueOf(value).trim());
		}
		catch (NumberFormatException e) {
			throw new IllegalArgumentException("Argument " + key + " must be a number", e);
		}
	}

	static boolean optionalBoolean(Map<String, Object> args, String key, boolean defaultValue) {
		Object value = args.get(key);
		if (value == null) {
			return defaultValue;
		}
		if (value instanceof Boolean bool) {
			return bool;
		}
		return Boolean.parseBoolean(String.valueOf(value).trim());
	}
}
