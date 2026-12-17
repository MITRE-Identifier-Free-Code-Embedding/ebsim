package ghidra.features.bsim.embedding.headless;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.nio.file.Path;
import java.util.*;

public final class HeadlessArguments {
	private final Map<String, String> values;

	private HeadlessArguments(Map<String, String> values) {
		this.values = Map.copyOf(values);
	}

	public static HeadlessArguments parse(String[] args) {
		Map<String, String> parsed = new LinkedHashMap<>();
		for (int i = 0; i < args.length; i++) {
			String token = args[i];
			if (!token.startsWith("--") || token.length() == 2) {
				throw new IllegalArgumentException("Unexpected positional argument: " + token);
			}
			String key;
			String value;
			int equals = token.indexOf('=');
			if (equals > 2) {
				key = normalizeKey(token.substring(2, equals));
				value = token.substring(equals + 1);
			}
			else {
				key = normalizeKey(token.substring(2));
				if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
					value = args[++i];
				}
				else {
					value = "true";
				}
			}
			parsed.put(key, value);
		}
		return new HeadlessArguments(parsed);
	}

	public String command() {
		return require("command");
	}

	public Path dbPath() {
		return path("db");
	}

	public boolean has(String key) {
		return values.containsKey(normalizeKey(key));
	}

	public String optional(String key, String defaultValue) {
		String value = values.get(normalizeKey(key));
		return value == null ? defaultValue : value;
	}

	public String optionalAny(String defaultValue, String... keys) {
		for (String key : keys) {
			if (has(key)) {
				return optional(key, defaultValue);
			}
		}
		return defaultValue;
	}

	public String require(String key) {
		String value = values.get(normalizeKey(key));
		if (value == null || value.isBlank() || "true".equals(value)) {
			throw new IllegalArgumentException("--" + key + " is required");
		}
		return value;
	}

	public Path path(String key) {
		return Path.of(require(key)).toAbsolutePath();
	}

	public Path optionalPath(String key) {
		return has(key) ? Path.of(require(key)).toAbsolutePath() : null;
	}

	public int intValue(String key, int defaultValue) {
		if (!has(key)) {
			return defaultValue;
		}
		String text = require(key);
		try {
			return Integer.parseInt(text);
		}
		catch (NumberFormatException e) {
			throw new IllegalArgumentException("--" + key + " must be an integer: " + text, e);
		}
	}

	public long longValue(String key, long defaultValue) {
		if (!has(key)) {
			return defaultValue;
		}
		String text = require(key);
		try {
			return Long.parseLong(text);
		}
		catch (NumberFormatException e) {
			throw new IllegalArgumentException("--" + key + " must be an integer: " + text, e);
		}
	}

	public double doubleValue(String key, double defaultValue) {
		if (!has(key)) {
			return defaultValue;
		}
		String text = require(key);
		try {
			return Double.parseDouble(text);
		}
		catch (NumberFormatException e) {
			throw new IllegalArgumentException("--" + key + " must be a number: " + text, e);
		}
	}

	public Integer optionalInt(String key) {
		return has(key) ? intValue(key, -1) : null;
	}

	public boolean flag(String key) {
		if (!has(key)) {
			return false;
		}
		String value = optional(key, "true");
		return switch (value.trim().toLowerCase(Locale.ROOT)) {
			case "true", "yes", "y", "1", "on" -> true;
			case "false", "no", "n", "0", "off" -> false;
			default -> throw new IllegalArgumentException("--" + key +
				" must be a boolean flag, not " + value);
		};
	}

	public Set<String> keys() {
		return values.keySet();
	}

	private static String normalizeKey(String key) {
		String normalized = Objects.requireNonNull(key, "key").trim().toLowerCase(Locale.ROOT);
		if (normalized.isBlank()) {
			throw new IllegalArgumentException("Option name must not be blank");
		}
		return normalized;
	}
}
