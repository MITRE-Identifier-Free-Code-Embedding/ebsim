package ghidra.features.bsim.embedding.engine;

import java.io.IOException;

import ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator;
import ghidra.features.bsim.embedding.engine.ManifestFile.Kind;

/** Chooses a server archive from the shipped inventory for this machine. */
public final class BuildSelector {
	private BuildSelector() {
	}

	public static EngineBuild select(Platform platform, boolean forceCpu, boolean nvidia,
			EngineManifest manifest) throws IOException {
		String os = platform.os();
		String arch = platform.arch();
		if (!forceCpu && nvidia && arch.equals("x64") &&
			(os.equals("linux") || os.equals("windows"))) {
			for (ManifestFile file : manifest.files()) {
				if (file.kind() == Kind.SERVER && os.equals(file.os()) && arch.equals(file.arch()) &&
					file.variant().startsWith("cuda-")) {
					if (manifest.server(os, arch, "cpu").isEmpty()) {
						throw noBuild(os, arch, " CUDA requires a matching CPU fallback.");
					}
					return new EngineBuild(os, arch, file.variant(), Accelerator.CUDA);
				}
			}
		}
		Accelerator accelerator = !forceCpu && os.equals("macos") && arch.equals("arm64")
			? Accelerator.METAL : Accelerator.CPU;
		return cpuVariant(os, arch, accelerator, manifest);
	}

	public static EngineBuild cpuFallback(EngineBuild cuda, EngineManifest manifest)
			throws IOException {
		return cpuVariant(cuda.os(), cuda.arch(), Accelerator.CPU, manifest);
	}

	private static EngineBuild cpuVariant(String os, String arch, Accelerator accelerator,
			EngineManifest manifest) throws IOException {
		if (manifest.server(os, arch, "cpu").isEmpty()) {
			throw noBuild(os, arch, "");
		}
		return new EngineBuild(os, arch, "cpu", accelerator);
	}

	private static IOException noBuild(String os, String arch, String detail) {
		return new IOException("The built-in engine has no build for " + os + "/" + arch + "." +
			detail + " Connect to an embedding server instead.");
	}
}
