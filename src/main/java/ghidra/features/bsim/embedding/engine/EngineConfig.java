package ghidra.features.bsim.embedding.engine;

import java.util.Objects;
import java.util.regex.Pattern;

/** The settings that identify one shared running engine. */
public record EngineConfig(String tag, EngineBuild build, ManifestFile model, int contextTokens,
		int flagsVersion, boolean usesDefaultQuant) {
	private static final Pattern KEY_COMPONENT = Pattern.compile("[A-Za-z0-9._-]+");

	public EngineConfig(String tag, EngineBuild build, ManifestFile model, int contextTokens,
			int flagsVersion) {
		this(tag, build, model, contextTokens, flagsVersion, false);
	}

	public String key() {
		// Apple Silicon uses the same archive for Metal and forced CPU.
		String variant = build.accelerator() == EngineBuild.Accelerator.METAL ? "metal" : build.variant();
		return component(tag) + "-" + component(build.os()) + "-" + component(build.arch()) +
			"-" + component(variant) + "-" + component(model.quant()) + "-c" + contextTokens +
			"-f" + flagsVersion;
	}

	public BuiltinAddress address() {
		return new BuiltinAddress(model.quant(), contextTokens);
	}

	// Quant provenance guides fallback selection but does not identify a running engine.
	@Override
	public boolean equals(Object other) {
		return other instanceof EngineConfig config && Objects.equals(tag, config.tag) &&
			Objects.equals(build, config.build) && Objects.equals(model, config.model) &&
			contextTokens == config.contextTokens && flagsVersion == config.flagsVersion;
	}

	@Override
	public int hashCode() {
		return Objects.hash(tag, build, model, contextTokens, flagsVersion);
	}

	private static String component(String value) {
		if (value == null || !KEY_COMPONENT.matcher(value).matches()) {
			throw new IllegalArgumentException("Invalid engine configuration key component");
		}
		return value;
	}
}
