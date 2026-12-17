package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class ServeOptionsTest {
	@Test
	void defaultsAndFullInvocation() {
		var defaults = ServeOptions.parse(new String[0]);
		assertEquals("127.0.0.1", defaults.host());
		assertEquals(8080, defaults.port());
		assertEquals(32768, defaults.context());
		assertNull(defaults.quant());
		assertFalse(defaults.key().requested());
		assertNull(defaults.key().resolve(Map.of("LLAMA_API_KEY", "sentinel-key")));
		assertFalse(defaults.cpu());
		assertFalse(defaults.allowDownload());
		assertFalse(defaults.printOnly());

		var options = ServeOptions.parse(("--host ::1 --port auto --api-key env:TEST_KEY --quant F16 " +
			"--cpu --context 2048 --allow-download --print-only").split(" "));
		assertEquals(List.of("::1", 0, "F16", 2048, true, true, true), List.of(options.host(),
			options.port(), options.quant(), options.context(), options.cpu(), options.allowDownload(),
			options.printOnly()));
		assertTrue(options.key().requested());
		assertTrue("sentinel-key".equals(options.key().resolve(Map.of("TEST_KEY", "sentinel-key"))));
	}

	@Test
	void requireCudaIsOptInAndRejectsIncompatibleOptions() {
		assertFalse(ServeOptions.parse(new String[0]).requireCuda());
		assertTrue(ServeOptions.parse(new String[] { "--require-cuda" }).requireCuda());
		for (String conflict : List.of("--require-cuda", "--cpu", "--print-only",
			"--llama-server sentinel-path", "--model sentinel-path")) {
			var failure = assertThrows(IllegalArgumentException.class,
				() -> ServeOptions.parse(("--require-cuda " + conflict).split(" ")), conflict);
			assertTrue(failure.getMessage().contains("--require-cuda"));
			assertTrue(failure.getMessage().contains(conflict.split(" ")[0]));
			assertFalse(failure.getMessage().contains("sentinel-path"));
		}
	}

	@Test
	void normalizesPathsWithoutAccessingThem() {
		var options = ServeOptions.parse(new String[] { "--folder", "local files", "--cache",
			"parent/../cache dir", "--llama-server", "server dir/llama-server", "--model",
			"model dir/m.gguf" });
		assertEquals(List.of("local files", "cache dir", "server dir/llama-server", "model dir/m.gguf")
			.stream().map(name -> Path.of(name).toAbsolutePath()).toList(),
			List.of(options.folder(), options.cache(), options.llamaServer(), options.model()));
	}

	@Test
	void acceptsFixedPortAndContextBoundariesAndNormalizesIpv6() {
		var options = ServeOptions.parse("--host [2001:db8::1] --port 65535 --context 2 --quant Q8_0"
			.split(" "));
		assertEquals("2001:db8::1", options.host());
		assertEquals(65535, options.port());
		assertEquals(2, options.context());
		assertEquals("Q8_0", options.quant());
		assertEquals("server.example", ServeOptions.parse(new String[] { "--host", "server.example" })
			.host());
		assertEquals(1, ServeOptions.parse(new String[] { "--port", "1" }).port());
		assertEquals(32768, ServeOptions.parse(new String[] { "--context", "32768" }).context());
	}

	@Test
	void rejectsMalformedInputsWithoutEchoingValues() {
		for (String args : List.of("--port 0", "--port 65536", "--port +1", "--context 1",
			"--context 32769", "--quant Q4", "--host http://localhost", "--host localhost:8080",
			"--host localhost/path", "--host user@localhost", "--host localhost#fragment",
			"--host [::1", "--host 2001:::1", "--api-key env:", "--api-key env:1TEST",
			"--host", "--api-key --cpu", "--cpu --cpu", "--port 1 --port 2",
			"--port sentinel-key", "--unrecognized-sentinel-key")) {
			var failure = assertThrows(IllegalArgumentException.class,
				() -> ServeOptions.parse(args.split(" ")));
			assertFalse(failure.getMessage().contains("sentinel-key"));
			assertNull(failure.getCause());
		}
		var failure = assertThrows(IllegalArgumentException.class,
			() -> ServeOptions.parse(new String[] { "--model", "sentinel-key\0" }));
		assertFalse(failure.getMessage().contains("sentinel-key"));
		assertNull(failure.getCause());
	}

	@Test
	void numericOptionErrorsGiveTheAcceptedRange() {
		for (String value : List.of("0", "65536", "9999999999", "sentinel-key")) {
			var error = assertThrows(IllegalArgumentException.class,
				() -> ServeOptions.parse(new String[] { "--port", value }));
			assertTrue(error.getMessage().contains("1-65535 or auto"));
			assertFalse(error.getMessage().contains("sentinel-key"));
		}
		for (String value : List.of("1", "32769", "9999999999", "sentinel-key")) {
			var error = assertThrows(IllegalArgumentException.class,
				() -> ServeOptions.parse(new String[] { "--context", value }));
			assertTrue(error.getMessage().contains("2-32768"));
			assertFalse(error.getMessage().contains("sentinel-key"));
		}
	}

	@Test
	void keepsKeySourcesDistinctAndRedacted() {
		var literal = ServeOptions.parse(new String[] { "--api-key", "sentinel-key" });
		assertTrue(literal.key().requested());
		assertFalse(literal.key().generated());
		assertTrue("sentinel-key".equals(literal.key().resolve(Map.of())));
		assertFalse(literal.toString().contains("sentinel-key"));
		assertFalse(literal.key().toString().contains("sentinel-key"));
		assertTrue("--sentinel-key".equals(ServeOptions.parse(
			new String[] { "--api-key", "--sentinel-key" }).key().resolve(Map.of())));

		var env = ServeOptions.parse(new String[] { "--api-key", "env:TEST_KEY" }).key();
		assertFalse(env.toString().contains("TEST_KEY"));
		assertThrows(IllegalArgumentException.class, () -> env.resolve(Map.of()));
		for (String value : List.of("", "a b", "a\nb", "a\u007fb", "a\u0085b")) {
			assertThrows(IllegalArgumentException.class,
				() -> env.resolve(Map.of("TEST_KEY", value)));
			assertThrows(IllegalArgumentException.class,
				() -> ServeOptions.parse(new String[] { "--api-key", value }));
		}

		var generated = ServeOptions.parse(new String[] { "--api-key", "generate" }).key();
		assertTrue(generated.requested());
		assertTrue(generated.generated());
		String key = generated.resolve(Map.of());
		assertTrue(key.matches("[A-Za-z0-9_-]{43}"));
		assertFalse(key.equals(generated.resolve(Map.of())));
	}
}
