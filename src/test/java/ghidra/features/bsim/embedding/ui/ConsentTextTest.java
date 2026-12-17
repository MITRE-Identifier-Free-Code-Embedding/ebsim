package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.engine.ManifestFile;

class ConsentTextTest {
	@Test
	void statesEachFileAndTheTotalInMegabytes() {
		String description = ConsentText.describe(List.of(
			file("llama-server.zip", 12_500_000),
			file("model.gguf", 1_048_576_000)), 1_061_076_000);
		assertTrue(description.contains("llama-server.zip (12.5 MB)"), description);
		assertTrue(description.contains("model.gguf (1048.6 MB)"), description);
		assertTrue(description.contains("Total: 1061.1 MB"), description);
	}

	@Test
	void saysNothingIsDownloadedWithoutDownload() {
		assertTrue(ConsentText.describe(List.of(file("model.gguf", 1_000_000)), 1_000_000)
			.contains("Nothing is downloaded unless you choose Download."));
	}

	private static ManifestFile file(String name, long size) {
		return new ManifestFile(name, ManifestFile.Kind.MODEL, "gguf", "F16", size,
			"0".repeat(64), "", "", "", List.of());
	}
}
