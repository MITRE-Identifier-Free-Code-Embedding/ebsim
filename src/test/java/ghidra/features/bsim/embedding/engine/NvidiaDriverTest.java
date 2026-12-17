package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.engine.NvidiaDriver.Probe;

class NvidiaDriverTest {
	@Test
	void nvidiaDetectedFromProcFile() {
		Probe probe = new Probe(Path.of("/proc/driver/nvidia/version")::equals,
			command -> fail("a present proc file should suffice"), "Linux", Map.of());
		assertTrue(NvidiaDriver.present(probe));
	}

	@Test
	void nvidiaDetectedFromNvcudaDll() {
		String root = "C:\\Windows";
		Path dll = Path.of(root, "System32", "nvcuda.dll");
		Probe probe = new Probe(dll::equals, command -> fail("a present DLL should suffice"),
			"Windows 11", Map.of("SystemRoot", root));
		assertTrue(NvidiaDriver.present(probe));
	}

	@Test
	void nvidiaSmiListingCountsAsPresent() {
		for (String os : List.of("Linux", "Windows 11")) {
			Probe probe = new Probe(path -> false, command -> {
				assertEquals(List.of("nvidia-smi", "-L"), command);
				return Optional.of("Driver output\r\nGPU 0: NVIDIA Test GPU (UUID: GPU-test)\r\n");
			}, os, Map.of());
			assertTrue(NvidiaDriver.present(probe));
		}
	}

	@Test
	void nvidiaSmiTimeoutMeansAbsent() {
		Probe probe = new Probe(path -> false, command -> Optional.empty(), "Linux", Map.of());
		assertFalse(NvidiaDriver.present(probe));
	}

	@Test
	void nvidiaSmiWithoutGpuListingMeansAbsent() {
		Probe probe = new Probe(path -> false, command -> Optional.of("No devices were found\n"),
			"Linux", Map.of());
		assertFalse(NvidiaDriver.present(probe));
	}

	@Test
	void rejectsNullOsNameInProbeConstructor() {
		assertThrows(NullPointerException.class,
			() -> new Probe(path -> false, command -> Optional.empty(), null, Map.of()));
	}

	@Test
	void prefersStandardLinuxExecutableOverPath() {
		Path smi = Path.of("/usr/bin/nvidia-smi").toAbsolutePath();
		assertSmiCommand("Linux", Map.of(), List.of(smi), smi.toString());
	}

	@Test
	void prefersWindowsSystem32ThenNvsmiOverPath() {
		Path root = Path.of("Windows").toAbsolutePath();
		Path programs = Path.of("Program Files").toAbsolutePath();
		Path system32 = root.resolve(Path.of("System32", "nvidia-smi.exe"));
		Path nvsmi = programs.resolve(Path.of("NVIDIA Corporation", "NVSMI", "nvidia-smi.exe"));
		Map<String, String> env = Map.of("SystemRoot", root.toString(),
			"ProgramFiles", programs.toString());
		assertSmiCommand("Windows 11", env, List.of(system32, nvsmi), system32.toString());
		assertSmiCommand("Windows 11", env, List.of(nvsmi), nvsmi.toString());
		assertSmiCommand("Windows 11", env, List.of(), "nvidia-smi");
	}

	private static void assertSmiCommand(String os, Map<String, String> env, List<Path> installed,
			String expected) {
		Probe probe = new Probe(installed::contains, command -> {
			assertEquals(List.of(expected, "-L"), command);
			return Optional.of("GPU 0: Fake GPU\n");
		}, os, env);
		assertTrue(NvidiaDriver.present(probe));
	}

	@Test
	@DisabledOnOs(OS.WINDOWS)
	void realCommandTimesOutAndCleansUpOutput(@TempDir Path dir) throws Exception {
		Path script = dir.resolve("nvidia-smi");
		Files.writeString(script, "printf 'GPU 0: Fake GPU\\n'\nexec /bin/sleep 30\n");
		Path outputDir = Files.createDirectory(dir.resolve("output"));
		assertTimeoutPreemptively(Duration.ofSeconds(4), () -> assertTrue(
			NvidiaDriver.runCommand(List.of("/bin/sh", script.toString(), "-L"),
				Duration.ofMillis(200), outputDir).isEmpty()));
		assertTimeoutPreemptively(Duration.ofSeconds(3), () -> {
			while (true) {
				try (var files = Files.list(outputDir)) {
					if (files.findAny().isEmpty()) {
						break;
					}
				}
				Thread.sleep(10);
			}
		});
	}

	@Test
	void outputCreationFailureIsReported(@TempDir Path dir) {
		IOException failure = assertThrows(IOException.class, () ->
			NvidiaDriver.runCommand(List.of("nvidia-smi", "-L"), Duration.ofMillis(200),
				dir.resolve("missing")));
		assertTrue(failure.getMessage().contains("temporary NVIDIA probe output"));
	}

	@Test
	void systemProbeWarningRetainsMessageAndCause(@TempDir Path dir) {
		String property = "java.io.tmpdir";
		String previous = System.getProperty(property);
		var log = Logger.getLogger(NvidiaDriver.class.getName());
		boolean previousUseParentHandlers = log.getUseParentHandlers();
		var warnings = new ArrayList<LogRecord>();
		var handler = new Handler() {
			@Override
			public void publish(LogRecord record) {
				if (record.getLevel().equals(Level.WARNING)) {
					warnings.add(record);
				}
			}

			@Override
			public void flush() {}

			@Override
			public void close() {}
		};
		log.addHandler(handler);
		log.setUseParentHandlers(false);
		try {
			System.setProperty(property, dir.resolve("missing").toString());
			assertTrue(Probe.system().run().apply(List.of("nvidia-smi", "-L")).isEmpty());
			assertEquals(1, warnings.size());
			LogRecord warning = warnings.getFirst();
			assertEquals("Could not create temporary NVIDIA probe output.", warning.getMessage());
			var failure = assertInstanceOf(IOException.class, warning.getThrown());
			assertEquals(warning.getMessage(), failure.getMessage());
			assertInstanceOf(IOException.class, failure.getCause());
		}
		finally {
			System.setProperty(property, previous);
			log.removeHandler(handler);
			log.setUseParentHandlers(previousUseParentHandlers);
		}
	}

	@Test
	void cleansOutputWhenCommandCannotStart(@TempDir Path dir) throws IOException {
		assertTrue(NvidiaDriver.runCommand(List.of(dir.resolve("missing-command").toString(), "-L"),
			Duration.ofMillis(200), dir).isEmpty());
		try (var files = Files.list(dir)) {
			assertEquals(0, files.count());
		}
	}

	@Test
	void macosNeverReportsNvidia() {
		Probe probe = new Probe(path -> fail("macOS should skip driver files"),
			command -> fail("macOS should skip nvidia-smi"), "Mac OS X", Map.of());
		assertFalse(NvidiaDriver.present(probe));
	}
}
