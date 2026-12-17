package ghidra.features.bsim.embedding.mcp;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.Objects;
import java.util.function.BiFunction;
import java.util.function.Supplier;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;

import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import io.modelcontextprotocol.json.jackson.JacksonMcpJsonMapper;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.server.transport.HttpServletSseServerTransportProvider;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Embedded Jetty server hosting the MCP SDK for the EBSim plugin: streamable
 * HTTP at {@code /mcp}, legacy HTTP+SSE at {@code /sse}/{@code /message}, an
 * Origin-validation filter to guard against DNS rebinding, and a runtime port
 * file written on bind so external clients can discover the running server
 * without a fixed port.
 */
public final class EbsimMcpServer {
	private final EbsimMcpConfig cfg;
	private final EbsimMcpBackend backend;
	private final Path portFile;
	private final String ebsimVersion;
	private final Supplier<Program> currentProgramSupplier;

	private Server jettyServer;
	private McpSyncServer sseServer;
	private McpSyncServer streamableServer;
	private int boundPort = -1;
	private boolean wrotePortFile;

	/**
	 * @param currentProgramSupplier supplies the live active {@link Program}
	 *            (or {@code null} if none is active) at the moment each tool
	 *            call is dispatched. Called on whatever Jetty worker thread
	 *            is handling the call.
	 */
	public EbsimMcpServer(EbsimMcpConfig cfg, EbsimMcpBackend backend, Path portFile,
			String ebsimVersion, Supplier<Program> currentProgramSupplier) {
		this.cfg = cfg;
		this.backend = backend;
		this.portFile = portFile;
		this.ebsimVersion = ebsimVersion;
		this.currentProgramSupplier =
			Objects.requireNonNull(currentProgramSupplier, "currentProgramSupplier");
	}

	public void start() throws Exception {
		if (!cfg.isLoopback() && !hasToken()) {
			throw new IllegalStateException(
				"Refusing to bind EBSim MCP server to non-loopback host '" + cfg.host()
						+ "' without an authentication token configured.");
		}

		jettyServer = new Server();
		ServerConnector connector = new ServerConnector(jettyServer);
		connector.setHost(cfg.host());
		connector.setPort(cfg.port());
		jettyServer.addConnector(connector);

		ServletContextHandler context =
			new ServletContextHandler(ServletContextHandler.SESSIONS);
		context.setContextPath("/");
		jettyServer.setHandler(context);

		context.addFilter(OriginGuardFilter.class, "/*",
			EnumSet.of(DispatcherType.REQUEST));

		ObjectMapper objectMapper = new ObjectMapper();
		objectMapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
		JacksonMcpJsonMapper jsonMapper = new JacksonMcpJsonMapper(objectMapper);

		String messageEndpoint = "/message";
		String mcpEndpoint = "/mcp";

		HttpServletSseServerTransportProvider sseTransportProvider =
			HttpServletSseServerTransportProvider.builder()
					.jsonMapper(jsonMapper)
					.messageEndpoint(messageEndpoint)
					.keepAliveInterval(Duration.ofSeconds(15))
					.build();

		HttpServletStreamableServerTransportProvider streamableTransportProvider =
			HttpServletStreamableServerTransportProvider.builder()
					.jsonMapper(jsonMapper)
					.mcpEndpoint(mcpEndpoint)
					.keepAliveInterval(Duration.ofSeconds(15))
					.build();

		McpSchema.Implementation serverInfo =
			new McpSchema.Implementation("ebsim-mcp", ebsimVersion);
		McpSchema.ServerCapabilities capabilities =
			McpSchema.ServerCapabilities.builder().tools(true).build();

		var sseServerBuilder = McpServer.sync(sseTransportProvider)
				.serverInfo(serverInfo)
				.capabilities(capabilities);
		var streamableServerBuilder = McpServer.sync(streamableTransportProvider)
				.serverInfo(serverInfo)
				.capabilities(capabilities);

		for (McpSchema.Tool tool : backend.listTools()) {
			String toolName = tool.name();
			BiFunction<McpSyncServerExchange, McpSchema.CallToolRequest, McpSchema.CallToolResult> handler =
				(exchange, request) -> backend.call(toolName, request.arguments(),
					currentProgramSupplier.get());
			sseServerBuilder.toolCall(tool, handler);
			streamableServerBuilder.toolCall(tool, handler);
		}

		sseServer = sseServerBuilder.build();
		streamableServer = streamableServerBuilder.build();

		ServletHolder sseHolder = new ServletHolder("mcp-sse-transport", sseTransportProvider);
		sseHolder.setAsyncSupported(true);
		context.addServlet(sseHolder, "/sse");
		context.addServlet(sseHolder, messageEndpoint);

		ServletHolder streamableHolder =
			new ServletHolder("mcp-streamable-transport", streamableTransportProvider);
		streamableHolder.setAsyncSupported(true);
		context.addServlet(streamableHolder, mcpEndpoint + "/*");

		try {
			jettyServer.start();

			ServerConnector boundConnector = (ServerConnector) jettyServer.getConnectors()[0];
			boundPort = boundConnector.getLocalPort();

			String url = "http://" + cfg.host() + ":" + boundPort + mcpEndpoint;
			String sseUrl = "http://" + cfg.host() + ":" + boundPort + "/sse";
			EbsimMcpPortFile.Endpoint endpoint = new EbsimMcpPortFile.Endpoint(1, cfg.host(),
				boundPort, "streamable-http", url, sseUrl, ProcessHandle.current().pid(),
				Instant.now().toString(), ebsimVersion);
			EbsimMcpPortFile.write(portFile, endpoint);
			wrotePortFile = true;

			Msg.info(this, "EBSim MCP server listening on " + url);
		}
		catch (Exception e) {
			// Bind (or the port-file write that follows it) failed after the socket may
			// already be open: tear everything back down rather than leaking the port and
			// the MCP servers' threads.
			stop();
			throw e;
		}
	}

	public int boundPort() {
		return boundPort;
	}

	/**
	 * Stops Jetty, closes both MCP servers, and deletes the port file this
	 * instance wrote (if any). Each step is independent and best-effort: a
	 * failure in one step is logged but does not prevent the remaining steps
	 * from running.
	 * <p>
	 * The port file is deleted only when this instance actually wrote it on
	 * a successful bind. Concurrent Ghidra processes share one user-settings
	 * directory, so a server that never bound (e.g. {@link #start()} rolling
	 * back a failed bind) must not delete another, still-running instance's
	 * discovery file.
	 */
	public void stop() {
		if (streamableServer != null) {
			try {
				streamableServer.close();
			}
			catch (Exception e) {
				Msg.error(this, "Failed to close the MCP streamable-HTTP server", e);
			}
		}
		if (sseServer != null) {
			try {
				sseServer.close();
			}
			catch (Exception e) {
				Msg.error(this, "Failed to close the MCP SSE server", e);
			}
		}
		if (jettyServer != null) {
			try {
				jettyServer.stop();
			}
			catch (Exception e) {
				Msg.error(this, "Failed to stop the Jetty server", e);
			}
		}
		if (wrotePortFile) {
			// Delete the discovery file only if it still identifies THIS instance. A
			// co-running EBSim process (necessarily on a different port) may have
			// overwritten the shared file since we wrote it; deleting that peer's file
			// here would corrupt its discovery exactly as a failed-start rollback would.
			EbsimMcpPortFile.read(portFile).ifPresent(ep -> {
				if (ep.pid() == ProcessHandle.current().pid() && ep.port() == boundPort) {
					EbsimMcpPortFile.delete(portFile);
				}
			});
			wrotePortFile = false;
		}
	}

	private boolean hasToken() {
		// TODO: wire up real token configuration once auth support lands; for now the
		// non-loopback guard treats "no token configured" as always true, so binding to a
		// non-loopback host always fails fast rather than silently exposing the server.
		return false;
	}

	/**
	 * Rejects requests whose {@code Origin} header is present and does not
	 * identify localhost/127.0.0.1, guarding against DNS-rebinding attacks
	 * from malicious web pages against the loopback-bound server. Requests
	 * with no {@code Origin} header (e.g. non-browser clients) are allowed.
	 */
	public static final class OriginGuardFilter implements Filter {
		@Override
		public void doFilter(ServletRequest request, ServletResponse response,
				FilterChain chain) throws IOException, ServletException {
			HttpServletRequest httpRequest = (HttpServletRequest) request;
			String origin = httpRequest.getHeader("Origin");
			if (!isAllowedOrigin(origin)) {
				((HttpServletResponse) response).sendError(HttpServletResponse.SC_FORBIDDEN,
					"Origin not allowed: " + origin);
				return;
			}
			chain.doFilter(request, response);
		}

		/**
		 * A null/absent Origin (non-browser clients never send one) is
		 * allowed. A present Origin is allowed only when it parses as an
		 * {@code http}/{@code https} URI whose HOST is an exact match for
		 * localhost or a loopback address; this is a full URI parse plus
		 * exact-equality host check, never a prefix/substring match, so
		 * lookalike hosts such as {@code localhost.attacker.example} or
		 * {@code 127.0.0.1.attacker.example} are rejected.
		 */
		static boolean isAllowedOrigin(String origin) {
			if (origin == null) {
				return true;
			}
			URI uri;
			try {
				uri = URI.create(origin);
			}
			catch (IllegalArgumentException e) {
				return false;
			}
			String scheme = uri.getScheme();
			String host = uri.getHost();
			if (scheme == null || host == null) {
				return false;
			}
			if (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https")) {
				return false;
			}
			return host.equalsIgnoreCase("localhost") || host.equals("127.0.0.1")
					|| host.equals("::1") || host.equals("[::1]");
		}
	}
}
