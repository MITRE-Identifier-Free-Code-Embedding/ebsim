package ghidra.features.bsim.embedding.engine.launcher;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CudaStartupDiagnosticsTest {
	@ParameterizedTest
	@ValueSource(strings = { "E ", "0.00.123.456 E " })
	void recognizesErrorPrefixesWithoutAcceptingLookalikes(String prefix) {
		for (String line : new String[] {
			"CUDA error: out of memory",
			"ggml_backend_cuda_buffer_type_alloc_buffer: allocating 512.00 MiB on device 0: cudaMalloc failed: out of memory"
		}) {
			assertTrue(ServerLaunch.isCudaMemoryError(prefix + line));
			assertTrue(ServerLaunch.isCudaStartupError(prefix + line));
			assertFalse(ServerLaunch.isCudaMemoryError(prefix + "model metadata: " + line));
			assertFalse(ServerLaunch.isCudaStartupError(prefix + "model metadata: " + line));
			assertFalse(ServerLaunch.isCudaStartupError("model metadata: " + prefix + line));
			assertFalse(ServerLaunch.isCudaStartupError("0.00.123.456 I " + line));
			assertFalse(ServerLaunch.isCudaMemoryError("0.00.123.456 I " + line));
		}
		String driver = prefix + "ggml_cuda_init: failed to initialize CUDA: no CUDA-capable device is detected";
		assertTrue(ServerLaunch.isCudaStartupError(driver));
		assertFalse(ServerLaunch.isCudaMemoryError(driver));
	}

	@Test
	void recognizesPinnedBackendDiagnosticsAtTheStartOfALine() {
		// ggml_cuda_error, ggml_cuda_init and ggml_backend_cuda_buffer_type_alloc_buffer in b12651.
		for (String line : new String[] {
			"CUDA error: out of memory",
			"CUDA error: CUBLAS_STATUS_ALLOC_FAILED",
			"ggml_backend_cuda_buffer_type_alloc_buffer: allocating 512.00 MiB on device 0: cudaMalloc failed: out of memory"
		}) {
			assertTrue(ServerLaunch.isCudaMemoryError(line));
			assertTrue(ServerLaunch.isCudaStartupError(line));
			assertFalse(ServerLaunch.isCudaMemoryError("model metadata: " + line));
			assertFalse(ServerLaunch.isCudaStartupError("model metadata: " + line));
		}
		String driver = "ggml_cuda_init: failed to initialize CUDA: " +
			"CUDA driver version is insufficient for CUDA runtime version";
		assertTrue(ServerLaunch.isCudaStartupError(driver));
		assertFalse(ServerLaunch.isCudaMemoryError(driver));
		assertFalse(ServerLaunch.isCudaStartupError("model metadata: " + driver));
	}
}
