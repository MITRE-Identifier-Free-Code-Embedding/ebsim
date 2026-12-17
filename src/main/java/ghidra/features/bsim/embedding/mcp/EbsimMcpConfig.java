package ghidra.features.bsim.embedding.mcp;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public record EbsimMcpConfig(String host, int port, boolean enabled, boolean readOnly) {
    private static final String K_HOST = "ebsim.mcp.server.host";
    private static final String K_PORT = "ebsim.mcp.server.port";
    private static final String K_ENABLED = "ebsim.mcp.server.enabled";
    private static final String K_READONLY = "ebsim.mcp.server.readOnly";

    public static EbsimMcpConfig defaults() { return new EbsimMcpConfig("127.0.0.1", 8091, true, false); }

    public static EbsimMcpConfig load(Path file) {
        EbsimMcpConfig d = defaults();
        if (file == null || !Files.isRegularFile(file)) return d;
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(file)) { p.load(in); }
        catch (IOException e) { return d; }
        return new EbsimMcpConfig(
            p.getProperty(K_HOST, d.host()),
            parseInt(p.getProperty(K_PORT), d.port()),
            Boolean.parseBoolean(p.getProperty(K_ENABLED, Boolean.toString(d.enabled()))),
            Boolean.parseBoolean(p.getProperty(K_READONLY, Boolean.toString(d.readOnly()))));
    }

    public void save(Path file) {
        Properties p = new Properties();
        p.setProperty(K_HOST, host); p.setProperty(K_PORT, Integer.toString(port));
        p.setProperty(K_ENABLED, Boolean.toString(enabled));
        p.setProperty(K_READONLY, Boolean.toString(readOnly));
        try (OutputStream out = Files.newOutputStream(file)) { p.store(out, "EBSim MCP server config"); }
        catch (IOException e) { throw new UncheckedIOException(e); }
    }

    public boolean isLoopback() {
        String h = host.trim();
        return h.equals("127.0.0.1") || h.equals("::1") || h.equalsIgnoreCase("localhost");
    }

    private static int parseInt(String s, int dflt) {
        try { return s == null ? dflt : Integer.parseInt(s.trim()); } catch (NumberFormatException e) { return dflt; }
    }
}
