package ghidra.features.bsim.embedding.engine.launcher;

import java.io.IOException;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Properties;
import java.util.function.Function;
import java.util.regex.Pattern;

/** The client's verified artifact selection and launch flags, passed without credentials. */
public record LaunchSpec(List<String> serverCommand, Path modelPath, int contextTokens, int batch,
		int ubatch, String flashAttn, boolean cpuOnly, String alias, int idleSeconds, Path runDir,
		String modelSha256, String build, List<Path> partFolders, boolean cudaRequired) {
	public static final String FILE_NAME = "launch.properties";
	private static final Pattern SHA256 = Pattern.compile("[a-f0-9]{64}");
	private static final Pattern BUILD_ID = Pattern.compile("[A-Za-z0-9._+-]+");

	public LaunchSpec {
		serverCommand = List.copyOf(serverCommand);
		partFolders = List.copyOf(partFolders);
		Objects.requireNonNull(modelPath);
		Objects.requireNonNull(runDir);
		Objects.requireNonNull(flashAttn);
		Objects.requireNonNull(modelSha256);
		Objects.requireNonNull(build);
		if (serverCommand.isEmpty() || serverCommand.getFirst().isBlank() || contextTokens < 1 ||
				batch < 1 || ubatch < 1 || idleSeconds < 1 || alias == null || alias.isBlank() ||
				!(modelSha256.isEmpty() && build.isEmpty() ||
					SHA256.matcher(modelSha256).matches() && BUILD_ID.matcher(build).matches())) {
			throw new IllegalArgumentException("Invalid engine launch configuration");
		}
	}

	public LaunchSpec(List<String> serverCommand, Path modelPath, int contextTokens, int batch,
			int ubatch, String flashAttn, boolean cpuOnly, String alias, int idleSeconds, Path runDir,
			String modelSha256, String build, List<Path> partFolders) {
		this(serverCommand, modelPath, contextTokens, batch, ubatch, flashAttn, cpuOnly, alias,
			idleSeconds, runDir, modelSha256, build, partFolders, false);
	}

	/** A flag specification without a verified artifact selection. */
	public LaunchSpec(List<String> serverCommand, Path modelPath, int contextTokens, int batch, int ubatch,
			String flashAttn, boolean cpuOnly, String alias, int idleSeconds, Path runDir) {
		this(serverCommand, modelPath, contextTokens, batch, ubatch, flashAttn, cpuOnly, alias,
			idleSeconds, runDir, "", "", List.of());
	}

	public static LaunchSpec read(Path file) throws IOException {
		Properties props = new Properties();
		try (var reader = Files.newBufferedReader(file)) {
			props.load(reader);
			String cpu = required(props, "cpuOnly");
			String cuda = props.getProperty("cudaRequired", "false");
			if ((!cpu.equals("true") && !cpu.equals("false")) ||
					(!cuda.equals("true") && !cuda.equals("false"))) {
				throw new IllegalArgumentException("Invalid accelerator flag");
			}
			return new LaunchSpec(readList(props, "serverCommand", Function.identity()),
				Path.of(required(props, "modelPath")), Integer.parseInt(required(props, "contextTokens")),
				Integer.parseInt(required(props, "batch")), Integer.parseInt(required(props, "ubatch")),
				required(props, "flashAttn"), Boolean.parseBoolean(cpu), required(props, "alias"),
				Integer.parseInt(required(props, "idleSeconds")), Path.of(required(props, "runDir")),
				props.getProperty("modelSha256", ""), props.getProperty("build", ""),
				readList(props, "partFolders", Path::of), Boolean.parseBoolean(cuda));
		}
		catch (IllegalArgumentException e) {
			throw new IOException("Invalid engine launch specification", e);
		}
	}

	public void write(Path file) throws IOException {
		Properties props = new Properties();
		writeList(props, "serverCommand", serverCommand);
		writeList(props, "partFolders", partFolders);
		props.setProperty("modelPath", modelPath.toString());
		props.setProperty("contextTokens", Integer.toString(contextTokens));
		props.setProperty("batch", Integer.toString(batch));
		props.setProperty("ubatch", Integer.toString(ubatch));
		props.setProperty("flashAttn", flashAttn);
		props.setProperty("cpuOnly", Boolean.toString(cpuOnly));
		props.setProperty("cudaRequired", Boolean.toString(cudaRequired));
		props.setProperty("alias", alias);
		props.setProperty("idleSeconds", Integer.toString(idleSeconds));
		props.setProperty("runDir", runDir.toString());
		props.setProperty("modelSha256", modelSha256);
		props.setProperty("build", build);
		StringWriter text = new StringWriter();
		props.store(text, null);
		OwnerOnlyFiles.writeAtomically(file, text.toString());
	}

	public List<String> serverArgs(int port) {
		return ServerLaunch.arguments(serverCommand, modelPath, contextTokens, batch,
			ubatch, flashAttn, "127.0.0.1", port, alias, cpuOnly, List.of("--metrics"),
			List.of("--log-file", runDir.resolve("engine.log").toString(),
				"--sleep-idle-seconds", Long.toString(idleSeconds + 60L)));
	}

	private static <T> List<T> readList(Properties props, String name, Function<String, T> convert) {
		List<T> list = new ArrayList<>();
		for (int i = 0; props.containsKey(name + "." + i); i++) {
			list.add(convert.apply(required(props, name + "." + i)));
		}
		return list;
	}

	private static void writeList(Properties props, String name, List<?> list) {
		for (int i = 0; i < list.size(); i++) {
			props.setProperty(name + "." + i, list.get(i).toString());
		}
	}

	private static String required(Properties props, String name) {
		String value = props.getProperty(name);
		if (value == null) {
			throw new IllegalArgumentException("Missing launch property " + name);
		}
		return value;
	}
}
