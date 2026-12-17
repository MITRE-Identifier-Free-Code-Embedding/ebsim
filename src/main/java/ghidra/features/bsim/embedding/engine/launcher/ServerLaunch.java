package ghidra.features.bsim.embedding.engine.launcher;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Native embedding server arguments, environment and startup signals shared by both launchers. */
public final class ServerLaunch {
	public static final String SERVE_API_KEY_ENV = "EBSIM_API_KEY";
	private static final boolean LINUX = System.getProperty("os.name").startsWith("Linux");
	private static final String API_KEY_ENV = "LLAMA_API_KEY";
	private static final Set<String> AUTH_ENV = Set.of(API_KEY_ENV, "LLAMA_ARG_API_KEY",
		"LLAMA_API_KEY_FILE", "LLAMA_ARG_API_KEY_FILE", SERVE_API_KEY_ENV);
	private static final Pattern DEVICE = Pattern.compile("(?:CUDA|MTL)\\d+:.*");
	private static final Pattern BIND_FAILURE = Pattern.compile(
		"(?i)(could(?: not|n't) bind HTTP server socket|failed to bind|address already in use)");
	// Prefixes emitted by the pinned ggml CUDA backend.
	private static final String ERROR_PREFIX = "(?:(?:[0-9]+\\.[0-9]{2}\\.[0-9]{3}\\.[0-9]{3} )?E )?";
	private static final String CUDA_MALLOC_FAILURE =
		"ggml_backend_cuda_buffer_type_alloc_buffer: allocating [0-9.]+ MiB on device [0-9]+: cudaMalloc failed: ";
	private static final Pattern OUT_OF_MEMORY = Pattern.compile("^" + ERROR_PREFIX +
		"(?:CUDA error: |" + CUDA_MALLOC_FAILURE + ")(?:out of memory|CUBLAS_STATUS_ALLOC_FAILED)$");
	private static final Pattern CUDA_ERROR = Pattern.compile("^" + ERROR_PREFIX +
		"(?:CUDA error: |ggml_cuda_init: failed to initialize CUDA: |" + CUDA_MALLOC_FAILURE + ")\\S");

	private ServerLaunch() {
	}

	public static List<String> arguments(List<String> executable, Path model, int context, int batch,
			int ubatch, String flashAttention, String host, int port, String alias, boolean cpuOnly) {
		return arguments(executable, model, context, batch, ubatch, flashAttention, host, port,
			alias, cpuOnly, List.of(), List.of());
	}

	static List<String> arguments(List<String> executable, Path model, int context, int batch,
			int ubatch, String flashAttention, String host, int port, String alias, boolean cpuOnly,
			List<String> beforeWebUi, List<String> afterWebUi) {
		List<String> args = new ArrayList<>(executable);
		args.addAll(List.of("-m", model.toString(), "--embedding", "--pooling", "last",
			"-c", Integer.toString(context), "-b", Integer.toString(batch),
			"-ub", Integer.toString(ubatch)));
		if (!flashAttention.isBlank()) {
			args.addAll(List.of("-fa", flashAttention));
		}
		args.addAll(List.of("-np", "1", "--host", host, "--port", Integer.toString(port),
			"--alias", alias));
		args.addAll(beforeWebUi);
		args.add("--no-webui");
		args.addAll(afterWebUi);
		if (cpuOnly) {
			args.addAll(List.of("-ngl", "0"));
		}
		return args;
	}

	public static ProcessBuilder process(List<String> argv, List<Path> parts, String key) {
		ProcessBuilder builder = new ProcessBuilder(new ArrayList<>(argv)).redirectErrorStream(true);
		var environment = builder.environment();
		// Every setting is passed as an argument. Inherited LLAMA_ARG_ variables could change
		// the log format the startup checks read, or what the server binds, so none pass through.
		environment.keySet().removeIf(name -> {
			String upper = name.toUpperCase(Locale.ROOT);
			return AUTH_ENV.contains(upper) || upper.startsWith("LLAMA_ARG_");
		});
		if (key != null) {
			environment.put(API_KEY_ENV, key);
		}
		if (LINUX && !parts.isEmpty()) {
			environment.put("LD_LIBRARY_PATH", libraryPath(parts,
				environment.getOrDefault("LD_LIBRARY_PATH", "")));
		}
		return builder;
	}

	public static String libraryPath(List<Path> parts, String inherited) {
		if (parts.isEmpty()) {
			return inherited;
		}
		String prefix = parts.stream().map(Path::toString).collect(Collectors.joining(File.pathSeparator));
		return inherited.isEmpty() ? prefix : prefix + File.pathSeparator + inherited;
	}

	public static boolean isBindFailure(String line) {
		return BIND_FAILURE.matcher(line).find();
	}

	public static boolean isCudaStartupError(String line) {
		return CUDA_ERROR.matcher(line).find();
	}

	static boolean isCudaMemoryError(String line) {
		return OUT_OF_MEMORY.matcher(line).find();
	}

	/** Reports whether a recognized, successful device listing includes CUDA. */
	public static Optional<Boolean> cudaDevices(int exitCode, List<String> lines) {
		return exitCode == 0 ? cudaDevices(lines.iterator()) : Optional.empty();
	}

	static Optional<Boolean> cudaDevices(Iterator<String> lines) {
		boolean listedDevices = false;
		while (lines.hasNext()) {
			String label = lines.next().strip();
			if (DEVICE.matcher(label).matches()) {
				if (label.startsWith("CUDA")) {
					return Optional.of(true);
				}
				listedDevices = true;
			}
			listedDevices |= label.equals("Available devices:");
		}
		return listedDevices ? Optional.of(false) : Optional.empty();
	}
}
