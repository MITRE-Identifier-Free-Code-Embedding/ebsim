package ghidra.features.bsim.embedding.engine;

import java.time.Duration;
import java.util.List;

import ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator;
import ghidra.features.bsim.embedding.engine.launcher.EngineLauncher;

/** Defaults for built-in engine settings and launches. */
public final class EngineDefaults {
	public static final String DEFAULT_BASE_URL =
		"https://huggingface.co/the-mitre-corporation/BUSTA-IFCE-Qwen3-0.6B-GGUF/resolve/main";
	static final String SERVER_ARCHIVE_BASE_URL =
		"https://github.com/MITRE-Identifier-Free-Code-Embedding/ebsim/releases/download/v1.4.0";
	public static final String MODEL_ALIAS = "BUSTA-IFCE-Qwen3-0.6B";
	public static final int IDLE_MINUTES = 15;
	public static final Duration START_TIMEOUT = EngineLauncher.START_TIMEOUT;
	public static final Duration POLL_INTERVAL = EngineLauncher.POLL_INTERVAL;
	public static final int FLAGS_VERSION = 1;
	public static final int CONTEXT_TOKENS = 32768;
	// The full context is the default. Users can opt in to the smaller 8192-token context.
	public static final List<Integer> CONTEXT_CHOICES = List.of(8192, CONTEXT_TOKENS);
	public static final int BATCH = 2048;
	public static final int UBATCH = 2048;
	public static final String FLASH_ATTN = "on";

	// Quant of default_model_file in the pinned manifest.
	public static final String DEFAULT_MODEL_QUANT = "Q8_0";
	public static final String CPU_MODEL_QUANT = "F16";

	private EngineDefaults() {
	}

	/** The model quant to use by default for the selected execution device. */
	public static String defaultModelQuant(EngineBuild build) {
		return build.accelerator() == Accelerator.CPU ? CPU_MODEL_QUANT : DEFAULT_MODEL_QUANT;
	}
}
