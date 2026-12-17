package ghidra.features.bsim.embedding.engine;

/** A manifest server variant and the device selected to run it. */
public record EngineBuild(String os, String arch, String variant, Accelerator accelerator) {
	public enum Accelerator { METAL, CUDA, CPU }

	public String id() {
		return os + "-" + arch + "-" + variant;
	}
}
