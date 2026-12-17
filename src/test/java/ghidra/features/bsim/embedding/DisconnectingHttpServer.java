package ghidra.features.bsim.embedding;

import java.io.IOException;
import java.net.InetSocketAddress;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/** Owns its loopback port and drops requests before sending response headers. */
public final class DisconnectingHttpServer implements AutoCloseable {
	private final HttpServer server;

	public DisconnectingHttpServer() throws IOException {
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/", HttpExchange::close);
		server.start();
	}

	public String address() {
		return "http://127.0.0.1:" + server.getAddress().getPort();
	}

	@Override
	public void close() {
		server.stop(0);
	}
}
