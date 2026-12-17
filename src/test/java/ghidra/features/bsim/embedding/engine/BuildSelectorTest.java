package ghidra.features.bsim.embedding.engine;

import static ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator.*;
import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import ghidra.features.bsim.embedding.engine.EngineBuild.Accelerator;

class BuildSelectorTest {
	private static final EngineManifest MANIFEST = inventory(
		server("macos", "arm64", "cpu"), server("macos", "x64", "cpu"),
		server("linux", "x64", "cpu"), server("linux", "x64", "cuda-12.8"),
		server("linux", "arm64", "cpu"), server("windows", "x64", "cpu"),
		server("windows", "x64", "cuda-12.4"), server("windows", "arm64", "cpu"));

	@ParameterizedTest
	@CsvSource({
		"Mac OS X, aarch64, false, macos, arm64, cpu, METAL",
		"Mac OS X, x86_64, false, macos, x64, cpu, CPU",
		"Linux, amd64, true, linux, x64, cuda-12.8, CUDA",
		"Linux, amd64, false, linux, x64, cpu, CPU",
		"Windows 11, amd64, true, windows, x64, cuda-12.4, CUDA",
		"Windows 11, amd64, false, windows, x64, cpu, CPU",
		"Linux, aarch64, true, linux, arm64, cpu, CPU",
		"Windows 11, arm64, true, windows, arm64, cpu, CPU"
	})
	void selectsBuildPerPlatformAndDriver(String osName, String osArch, boolean nvidia,
			String os, String arch, String variant, Accelerator accelerator) throws IOException {
		Platform platform = Platform.of(osName, osArch);
		assertEquals(new Platform(os, arch), platform);
		EngineBuild build = BuildSelector.select(platform, false, nvidia, MANIFEST);
		assertEquals(new EngineBuild(os, arch, variant, accelerator), build);
		assertEquals(os + "-" + arch + "-" + variant, build.id());
	}

	@Test
	void forceCpuWinsOverDriverAndMetal() throws IOException {
		assertEquals(new EngineBuild("macos", "arm64", "cpu", CPU),
			BuildSelector.select(new Platform("macos", "arm64"), true, false, MANIFEST));
		assertEquals(new EngineBuild("linux", "x64", "cpu", CPU),
			BuildSelector.select(new Platform("linux", "x64"), true, true, MANIFEST));
	}

	@Test
	void usesManifestCudaVersionAndFallsBackToCpu() throws IOException {
		EngineManifest manifest = inventory(server("linux", "x64", "cuda-99.2"),
			server("linux", "x64", "cpu"));
		Platform platform = new Platform("linux", "x64");
		EngineBuild cuda = BuildSelector.select(platform, false, true, manifest);
		EngineBuild cpu = new EngineBuild("linux", "x64", "cpu", CPU);
		assertEquals(new EngineBuild("linux", "x64", "cuda-99.2", CUDA), cuda);
		assertEquals(cpu, BuildSelector.cpuFallback(cuda, manifest));
		assertEquals(cpu, BuildSelector.select(platform, false, true,
			inventory(server("linux", "x64", "cpu"))));
	}

	@Test
	void unsupportedPlatformIsRefusedWithMessage() {
		IOException failure = assertThrows(IOException.class, () ->
			BuildSelector.select(Platform.of("Linux", "ppc64le"), false, false, MANIFEST));
		assertEquals("The built-in engine has no build for linux/ppc64le. " +
			"Connect to an embedding server instead.", failure.getMessage());
	}

	@Test
	void cudaOnlyInventoryIsRefusedWithFallbackReason() {
		EngineManifest manifest = inventory(server("linux", "x64", "cuda-12.8"),
			server("windows", "x64", "cpu"), server("linux", "arm64", "cpu"));
		IOException failure = assertThrows(IOException.class, () ->
			BuildSelector.select(new Platform("linux", "x64"), false, true, manifest));
		assertTrue(failure.getMessage().contains("linux/x64"));
		assertTrue(failure.getMessage().contains("CUDA requires a matching CPU fallback"));
		assertTrue(failure.getMessage().contains("Connect to an embedding server instead."));
	}

	@Test
	void missingCpuFallbackIsRefusedWithMessage() {
		EngineBuild cuda = new EngineBuild("linux", "x64", "cuda-12.8", CUDA);
		IOException failure = assertThrows(IOException.class, () ->
			BuildSelector.cpuFallback(cuda, inventory(server("linux", "x64", "cuda-12.8"))));
		assertEquals("The built-in engine has no build for linux/x64. " +
			"Connect to an embedding server instead.", failure.getMessage());
	}

	private static EngineManifest inventory(ManifestFile... servers) {
		return new EngineManifest(2, "synthetic", "b12345", "model.gguf", List.of(servers));
	}

	private static ManifestFile server(String os, String arch, String variant) {
		return new ManifestFile(os + "-" + arch + "-" + variant + ".zip", ManifestFile.Kind.SERVER,
			"zip", null, 100, "a".repeat(64), os, arch, variant, List.of());
	}
}
