package ghidra.features.bsim.embedding.engine;

import java.util.regex.Pattern;

/** The portable model quant and context stored with a built-in engine database. */
public record BuiltinAddress(String quant, int contextTokens) {
	public static final String PREFIX = "ebsim-builtin:";
	private static final Pattern ADDRESS = Pattern.compile(PREFIX + "(F16|Q8_0)/c([1-9][0-9]{0,8})");

	public BuiltinAddress {
		if (!EngineDefaults.CPU_MODEL_QUANT.equals(quant) &&
				!EngineDefaults.DEFAULT_MODEL_QUANT.equals(quant)) {
			throw new IllegalArgumentException("Unsupported built-in engine model quant.");
		}
		if (!EngineDefaults.CONTEXT_CHOICES.contains(contextTokens)) {
			throw new IllegalArgumentException("Unsupported built-in engine context.");
		}
	}

	public static boolean isBuiltin(String serverAddress) {
		return serverAddress != null && serverAddress.startsWith(PREFIX);
	}

	public static BuiltinAddress parse(String serverAddress) {
		var match = ADDRESS.matcher(serverAddress == null ? "" : serverAddress);
		if (!match.matches()) {
			throw new IllegalArgumentException("Invalid built-in engine address.");
		}
		return new BuiltinAddress(match.group(1), Integer.parseInt(match.group(2)));
	}

	public String format() {
		return PREFIX + quant + "/c" + contextTokens;
	}

	public int maxTokens() {
		return contextTokens - 1;
	}
}
