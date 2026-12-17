package ghidra.features.bsim.embedding.mcp;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.program.model.listing.Program;
import io.modelcontextprotocol.spec.McpSchema;

class EbsimMcpServerIT {

	@Test
	void callToolReceivesTheSuppliedCurrentProgram(@TempDir Path dir) throws Exception {
		Program sentinel = EbsimMcpBackendTest.fakeProgram();
		AtomicReference<Program> received = new AtomicReference<>();
		EbsimMcpBackend backend = new EbsimMcpBackend(false);
		backend.register(new EbsimMcpTool() {
			@Override
			public String name() {
				return "ebsim_program_probe";
			}

			@Override
			public String description() {
				return "records the program it was called with";
			}

			@Override
			public McpSchema.JsonSchema inputSchema() {
				return new McpSchema.JsonSchema("object", Map.of(), List.of(), false, null, null);
			}

			@Override
			public McpSchema.CallToolResult execute(Map<String, Object> args, Program program) {
				received.set(program);
				return McpSchema.CallToolResult.builder().addTextContent("ok").build();
			}

			@Override
			public boolean isReadOnly() {
				return true;
			}
		});
		EbsimMcpConfig cfg = new EbsimMcpConfig("127.0.0.1", 0, true, false);
		EbsimMcpServer server = new EbsimMcpServer(cfg, backend, dir.resolve("ebsim-mcp.json"), "test",
			() -> sentinel);
		server.start();
		try {
			String mcpUrl = "http://127.0.0.1:" + server.boundPort() + "/mcp";
			McpSchema.CallToolResult result =
				McpTestClient.callTool(mcpUrl, "ebsim_program_probe", Map.of());
			assertFalse(result.isError());
		}
		finally {
			server.stop();
		}
		assertSame(sentinel, received.get(),
			"the server must dispatch the live supplied program, not a hard-coded null");
	}

	@Test
	void startsBindsWritesPortFileAndListsTools(@TempDir Path dir) throws Exception {
		EbsimMcpBackend backend = new EbsimMcpBackend(false);
		backend.register(EbsimMcpBackendTest.fake("ebsim_ping", true));
		EbsimMcpConfig cfg = new EbsimMcpConfig("127.0.0.1", 0, true, false);
		Path portFile = dir.resolve("ebsim-mcp.json");
		EbsimMcpServer server = new EbsimMcpServer(cfg, backend, portFile, "test", () -> null);
		server.start();
		try {
			int port = server.boundPort();
			assertTrue(port > 0);
			EbsimMcpPortFile.Endpoint ep = EbsimMcpPortFile.read(portFile).orElseThrow();
			assertEquals(port, ep.port());
			assertEquals("http://127.0.0.1:" + port + "/mcp", ep.url());

			List<String> names = McpTestClient.listToolNames(ep.url());
			assertTrue(names.contains("ebsim_ping"));
		}
		finally {
			server.stop();
		}
		assertTrue(EbsimMcpPortFile.read(portFile).isEmpty(), "port file removed on stop");
	}

	@Test
	void rejectsHostileOriginButStillServesAllowedRequests(@TempDir Path dir) throws Exception {
		EbsimMcpBackend backend = new EbsimMcpBackend(false);
		backend.register(EbsimMcpBackendTest.fake("ebsim_ping", true));
		EbsimMcpConfig cfg = new EbsimMcpConfig("127.0.0.1", 0, true, false);
		EbsimMcpServer server =
			new EbsimMcpServer(cfg, backend, dir.resolve("ebsim-mcp.json"), "test", () -> null);
		server.start();
		try {
			int port = server.boundPort();
			String mcpUrl = "http://127.0.0.1:" + port + "/mcp";

			HttpClient httpClient = HttpClient.newHttpClient();
			HttpRequest hostileRequest = HttpRequest.newBuilder(URI.create(mcpUrl))
					.header("Origin", "http://evil.com")
					.header("Content-Type", "application/json")
					.POST(HttpRequest.BodyPublishers.ofString("{}"))
					.build();
			HttpResponse<String> hostileResponse =
				httpClient.send(hostileRequest, HttpResponse.BodyHandlers.ofString());
			assertEquals(403, hostileResponse.statusCode());

			List<String> names = McpTestClient.listToolNames(mcpUrl);
			assertTrue(names.contains("ebsim_ping"));
		}
		finally {
			server.stop();
		}
	}

	@Test
	void refusesNonLoopbackWithoutToken(@TempDir Path dir) {
		EbsimMcpServer server = new EbsimMcpServer(new EbsimMcpConfig("0.0.0.0", 0, true, false),
			new EbsimMcpBackend(false), dir.resolve("p.json"), "test", () -> null);
		assertThrows(IllegalStateException.class, server::start);
	}

	@Test
	void failedStartDoesNotDeleteAnotherInstancesPortFile(@TempDir Path dir) throws Exception {
		Path portFile = dir.resolve("ebsim-mcp.json");
		EbsimMcpPortFile.Endpoint liveInstance = new EbsimMcpPortFile.Endpoint(1, "127.0.0.1",
			5555, "streamable-http", "http://127.0.0.1:5555/mcp", "http://127.0.0.1:5555/sse",
			ProcessHandle.current().pid(), "2026-01-01T00:00:00Z", "test");
		EbsimMcpPortFile.write(portFile, liveInstance);

		// A second server instance in the same (shared) settings directory that
		// never successfully binds: start() must throw before writing/touching
		// the port file, and the ensuing rollback stop() must leave the first
		// instance's still-live port file alone.
		EbsimMcpServer second = new EbsimMcpServer(new EbsimMcpConfig("0.0.0.0", 0, true, false),
			new EbsimMcpBackend(false), portFile, "test", () -> null);
		assertThrows(IllegalStateException.class, second::start);
		second.stop();

		EbsimMcpPortFile.Endpoint survived = EbsimMcpPortFile.read(portFile).orElseThrow(
			() -> new AssertionError("first instance's port file was deleted by the second"));
		assertEquals(liveInstance.port(), survived.port());
		assertEquals(liveInstance.pid(), survived.pid());
	}
}
