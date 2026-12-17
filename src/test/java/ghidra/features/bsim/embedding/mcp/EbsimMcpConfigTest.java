package ghidra.features.bsim.embedding.mcp;
import java.nio.file.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

class EbsimMcpConfigTest {
    @Test void defaultsWhenFileMissing() {
        var cfg = EbsimMcpConfig.load(Path.of("/nonexistent/ebsim-mcp.properties"));
        assertEquals("127.0.0.1", cfg.host());
        assertEquals(8091, cfg.port());
        assertTrue(cfg.enabled());
        assertFalse(cfg.readOnly());
        assertTrue(cfg.isLoopback());
    }
    @Test void roundTrips(@TempDir Path dir) {
        var file = dir.resolve("ebsim-mcp.properties");
        new EbsimMcpConfig("0.0.0.0", 9000, false, true).save(file);
        var cfg = EbsimMcpConfig.load(file);
        assertEquals("0.0.0.0", cfg.host());
        assertEquals(9000, cfg.port());
        assertFalse(cfg.enabled());
        assertTrue(cfg.readOnly());
        assertFalse(cfg.isLoopback());
    }
}
