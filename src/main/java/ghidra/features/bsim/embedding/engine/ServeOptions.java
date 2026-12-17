package ghidra.features.bsim.embedding.engine;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** Options for serving the embedding model in a foreground process. */
record ServeOptions(String host, int port, KeySource key, String quant, boolean cpu, int context,
		Path folder, boolean allowDownload, Path cache, Path llamaServer, Path model,
		boolean printOnly, boolean requireCuda) {
	static final int DEFAULT_PORT = 8080;
	private static final Set<String> FLAGS =
		Set.of("--cpu", "--allow-download", "--print-only", "--require-cuda");
	private static final Set<String> VALUE_OPTIONS = Set.of("--host", "--port", "--api-key",
		"--quant", "--context", "--folder", "--cache", "--llama-server", "--model");

	static ServeOptions parse(String[] args) {
		Map<String, String> options = new HashMap<>();
		for (int i = 0; i < args.length; i++) {
			String option = args[i];
			boolean flag = FLAGS.contains(option);
			if (!flag && !VALUE_OPTIONS.contains(option)) {
				throw new IllegalArgumentException("Unknown serve option.");
			}
			if (options.containsKey(option)) {
				throw new IllegalArgumentException("Duplicate option " + option + ".");
			}
			if (flag) {
				options.put(option, "");
				continue;
			}
			if (++i == args.length || FLAGS.contains(args[i]) || VALUE_OPTIONS.contains(args[i])) {
				throw new IllegalArgumentException("Missing value for " + option + ".");
			}
			options.put(option, args[i]);
		}

		boolean requireCuda = options.containsKey("--require-cuda");
		if (requireCuda) {
			for (String incompatible : new String[] { "--cpu", "--print-only", "--llama-server", "--model" }) {
				if (options.containsKey(incompatible)) {
					throw new IllegalArgumentException("--require-cuda cannot be used with " + incompatible + ".");
				}
			}
		}
		String host = parseHost(options.getOrDefault("--host", "127.0.0.1"));
		String port = options.getOrDefault("--port", Integer.toString(DEFAULT_PORT));
		String quant = options.get("--quant");
		String context = options.get("--context");
		if (quant != null && !EngineDefaults.DEFAULT_MODEL_QUANT.equals(quant) &&
			!EngineDefaults.CPU_MODEL_QUANT.equals(quant)) {
			throw invalidValue("--quant");
		}
		return new ServeOptions(host, "auto".equals(port) ? 0 : boundedInteger("--port", port, 1, 65535),
			KeySource.parse(options.get("--api-key")), quant, options.containsKey("--cpu"),
			context == null ? EngineDefaults.CONTEXT_TOKENS :
				boundedInteger("--context", context, 2, EngineDefaults.CONTEXT_TOKENS),
			optionalPath(options, "--folder"), options.containsKey("--allow-download"),
			optionalPath(options, "--cache"), optionalPath(options, "--llama-server"),
			optionalPath(options, "--model"), options.containsKey("--print-only"), requireCuda);
	}

	private static String parseHost(String value) {
		String authority = value.contains(":") && !value.startsWith("[") ? "[" + value + "]" : value;
		try {
			// Use the URI parser to validate a host without resolving it or accepting URL components.
			if (authority.equals(new URI("http://" + authority).getHost())) {
				return authority.startsWith("[") ? authority.substring(1, authority.length() - 1) : value;
			}
		}
		catch (URISyntaxException ignored) {
			// The URI exception includes the input value.
		}
		throw invalidValue("--host");
	}

	private static int boundedInteger(String option, String value, int min, int max) {
		try {
			if (value.matches("[0-9]+")) {
				int parsed = Integer.parseInt(value);
				if (parsed >= min && parsed <= max) {
					return parsed;
				}
			}
		}
		catch (NumberFormatException ignored) {
			// The number exception includes the input value.
		}
		throw new IllegalArgumentException("Invalid value for " + option + ". Expected " +
			min + "-" + max + (option.equals("--port") ? " or auto." : "."));
	}

	private static Path optionalPath(Map<String, String> options, String option) {
		String value = options.get(option);
		if (value == null) {
			return null;
		}
		try {
			if (!value.isBlank()) {
				return Path.of(value).toAbsolutePath().normalize();
			}
		}
		catch (InvalidPathException ignored) {
			// The path exception includes the input value.
		}
		throw invalidValue(option);
	}

	private static IllegalArgumentException invalidValue(String option) {
		return new IllegalArgumentException("Invalid value for " + option + ".");
	}

	static final class KeySource {
		private enum Kind { NONE, LITERAL, ENVIRONMENT, GENERATED }

		private final Kind kind;
		private final String value;

		private KeySource(Kind kind, String value) {
			this.kind = kind;
			this.value = value;
		}

		private static KeySource parse(String value) {
			if (value == null) {
				return new KeySource(Kind.NONE, null);
			}
			if (value.equals("generate")) {
				return new KeySource(Kind.GENERATED, null);
			}
			if (value.startsWith("env:")) {
				String name = value.substring(4);
				if (!name.matches("[A-Za-z_][A-Za-z0-9_]*")) {
					throw invalidValue("--api-key");
				}
				return new KeySource(Kind.ENVIRONMENT, name);
			}
			return new KeySource(Kind.LITERAL, requireKey(value));
		}

		boolean requested() {
			return kind != Kind.NONE;
		}

		boolean generated() {
			return kind == Kind.GENERATED;
		}

		String suppliedValue(Map<String, String> environment) {
			return switch (kind) {
				case LITERAL -> value;
				case ENVIRONMENT -> environment.get(value);
				default -> null;
			};
		}

		String resolve(Map<String, String> environment) {
			return switch (kind) {
				case NONE -> null;
				case LITERAL -> value;
				case ENVIRONMENT -> requireKey(environment.get(value));
				case GENERATED -> {
					byte[] bytes = new byte[32];
					new SecureRandom().nextBytes(bytes);
					yield Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
				}
			};
		}

		String resolveCudaKit(Map<String, String> environment) {
			String key = generated() ? resolve(environment) : suppliedValue(environment);
			// llama-server parses LLAMA_API_KEY as CSV. Use the same bearer alphabet as acceptance.sh.
			if (key == null || key.length() < 16 || !key.matches("[A-Za-z0-9._~+/-]+=*")) {
				throw new IllegalArgumentException(
					"CUDA-required mode needs one API key of at least 16 characters in bearer-token syntax.");
			}
			return key;
		}

		private static String requireKey(String key) {
			if (key == null || !key.matches("[!-~]+")) {
				throw invalidValue("--api-key");
			}
			return key;
		}

		@Override
		public String toString() {
			return requested() ? "<redacted>" : "<unset>";
		}
	}
}
