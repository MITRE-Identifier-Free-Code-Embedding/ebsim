package ghidra.features.bsim.embedding.mcp;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EbsimMcpPortFileTest {
	@Test
	void writeReadRoundTrip(@TempDir Path dir) {
		Path file = dir.resolve("ebsim-mcp.json");
		EbsimMcpPortFile.Endpoint ep = new EbsimMcpPortFile.Endpoint(1, "127.0.0.1", 8091,
			"streamable-http", "http://127.0.0.1:8091/mcp", "http://127.0.0.1:8091/sse",
			ProcessHandle.current().pid(), "2026-08-15T14:00:00Z", "1.2.1");
		EbsimMcpPortFile.write(file, ep);
		EbsimMcpPortFile.Endpoint read = EbsimMcpPortFile.read(file).orElseThrow();
		assertEquals(8091, read.port());
		assertEquals("http://127.0.0.1:8091/mcp", read.url());
		assertFalse(EbsimMcpPortFile.isStale(read));
	}

	@Test
	void readMissingIsEmpty(@TempDir Path dir) {
		assertTrue(EbsimMcpPortFile.read(dir.resolve("nope.json")).isEmpty());
	}

	@Test
	void staleWhenPidDead(@TempDir Path dir) {
		EbsimMcpPortFile.Endpoint ep = new EbsimMcpPortFile.Endpoint(1, "127.0.0.1", 8091,
			"streamable-http", "u", "s", 999_999_999L, "t", "1.2.1");
		assertTrue(EbsimMcpPortFile.isStale(ep));
	}
}
