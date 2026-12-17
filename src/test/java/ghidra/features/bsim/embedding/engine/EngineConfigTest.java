package ghidra.features.bsim.embedding.engine;

import static ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator.*;
import static org.junit.jupiter.api.Assertions.*;

import java.util.List;

import org.junit.jupiter.api.Test;

class EngineConfigTest {
	private static final EngineBuild CPU_BUILD = new EngineBuild("macos", "arm64", "cpu", CPU);
	private static final ManifestFile MODEL = model("Q8_0");

	@Test
	void configKeyIsStableAndReadable() {
		assertEquals("b12651-macos-arm64-cpu-Q8_0-c32768-f1",
			new EngineConfig("b12651", CPU_BUILD, MODEL, 32768, 1).key());
	}

	@Test
	void configKeyChangesWithEveryField() {
		String original = new EngineConfig("b12651", CPU_BUILD, MODEL, 32768, 1).key();
		for (EngineConfig changed : List.of(
			new EngineConfig("b12652", CPU_BUILD, MODEL, 32768, 1),
			new EngineConfig("b12651", new EngineBuild("linux", "arm64", "cpu", CPU), MODEL, 32768, 1),
			new EngineConfig("b12651", new EngineBuild("macos", "x64", "cpu", CPU), MODEL, 32768, 1),
			new EngineConfig("b12651", new EngineBuild("macos", "arm64", "cpu", METAL), MODEL, 32768, 1),
			new EngineConfig("b12651", new EngineBuild("linux", "x64", "cuda-12.8", CUDA), MODEL, 32768, 1),
			new EngineConfig("b12651", CPU_BUILD, model("F16"), 32768, 1),
			new EngineConfig("b12651", CPU_BUILD, MODEL, 8192, 1),
			new EngineConfig("b12651", CPU_BUILD, MODEL, 32768, 2))) {
			assertNotEquals(original, changed.key());
			assertTrue(changed.key().matches("[A-Za-z0-9._-]+"));
		}
	}

	@Test
	void rejectsAnUnsafeKeyComponent() {
		assertThrows(IllegalArgumentException.class,
			() -> new EngineConfig("../tag", CPU_BUILD, MODEL, 32768, 1).key());
	}

	private static ManifestFile model(String quant) {
		return new ManifestFile("model-" + quant + ".gguf", ManifestFile.Kind.MODEL, "gguf", quant,
			1, "0".repeat(64), null, null, null, List.of());
	}
}
