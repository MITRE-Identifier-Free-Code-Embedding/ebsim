package ghidra.features.bsim.embedding.engine;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** A bounded HTTP/1.1 readiness exchange with no connection pooling or automatic retries. */
final class ForegroundReadiness implements AutoCloseable {
	private static final long REQUEST_NANOS = Duration.ofSeconds(2).toNanos();
	private static final int MAX_HEADERS = 16 * 1024;
	private static final int MAX_BODY = 64 * 1024;

	private final Socket socket = new Socket(Proxy.NO_PROXY);
	private final BufferedInputStream input;
	private final String authority;

	ForegroundReadiness(URI url, long deadline) throws IOException {
		authority = url.getRawAuthority();
		try {
			socket.connect(new InetSocketAddress(url.getHost(), url.getPort()),
				(int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(budget(deadline))));
			input = new BufferedInputStream(socket.getInputStream());
		}
		catch (IOException | RuntimeException e) {
			close();
			throw e;
		}
	}

	Response getHealth(long deadline) throws IOException, InterruptedException {
		return request("GET /health", null, null, deadline);
	}

	Response embed(String json, String key, long deadline) throws IOException, InterruptedException {
		return request("POST /v1/embeddings", json.getBytes(StandardCharsets.UTF_8), key, deadline);
	}

	private Response request(String target, byte[] body, String key, long deadline)
			throws IOException, InterruptedException {
		long wait = budget(deadline);
		var task = new FutureTask<>(() -> {
			String headers = target + " HTTP/1.1\r\nHost: " + authority + "\r\n";
			if (key != null) {
				headers += "Authorization: Bearer " + key + "\r\n";
			}
			if (body != null) {
				headers += "Content-Type: application/json\r\nContent-Length: " + body.length + "\r\n";
			}
			var output = socket.getOutputStream();
			output.write((headers + "\r\n").getBytes(StandardCharsets.US_ASCII));
			if (body != null) {
				output.write(body);
			}
			return readResponse();
		});
		Thread.ofVirtual().start(task);
		try {
			return task.get(wait, TimeUnit.NANOSECONDS);
		}
		catch (ExecutionException | TimeoutException e) {
			throw new IOException("The readiness exchange failed.");
		}
		finally {
			task.cancel(true);
		}
	}

	private Response readResponse() throws IOException {
		int[] remaining = { MAX_HEADERS };
		String status = line(remaining);
		if (!status.matches("HTTP/1\\.1 [2-5][0-9]{2}( .*)?")) {
			throw new IOException("Invalid readiness status.");
		}
		int code = Integer.parseInt(status.substring(9, 12));
		boolean reusable = true;
		boolean chunked = false;
		int contentLength = -1;
		for (String header; !(header = line(remaining)).isEmpty();) {
			int colon = header.indexOf(':');
			if (colon < 1) {
				throw new IOException("Invalid readiness header.");
			}
			String value = header.substring(colon + 1).strip();
			switch (header.substring(0, colon).toLowerCase(Locale.ROOT)) {
				case "connection" -> {
					for (String option : value.split(",")) {
						reusable &= !option.strip().equalsIgnoreCase("close");
					}
				}
				case "content-length" -> {
					if (contentLength >= 0) {
						throw new IOException("Duplicate readiness content length.");
					}
					contentLength = length(value, 10);
				}
				case "transfer-encoding" -> {
					if (chunked || !value.equalsIgnoreCase("chunked")) {
						throw new IOException("Unexpected readiness transfer encoding.");
					}
					chunked = true;
				}
				default -> { }
			}
		}
		if (chunked && contentLength >= 0) {
			throw new IOException("Ambiguous readiness response length.");
		}
		if (chunked) {
			return new Response(code, reusable, chunks(remaining));
		}
		if (contentLength < 0 && code != 204 && code != 304) {
			throw new IOException("Readiness response has no reusable framing.");
		}
		return new Response(code, reusable, read(Math.max(0, contentLength)));
	}

	private byte[] chunks(int[] remaining) throws IOException {
		var result = new ByteArrayOutputStream();
		for (;;) {
			String field = line(remaining);
			int semicolon = field.indexOf(';');
			int size = length(semicolon < 0 ? field : field.substring(0, semicolon), 16);
			if (size == 0) {
				while (!line(remaining).isEmpty()) {
					// Discard trailers within the header limit.
				}
				return result.toByteArray();
			}
			if (size > MAX_BODY - result.size()) {
				throw new IOException("Readiness response is too large.");
			}
			result.writeBytes(read(size));
			if (!line(remaining).isEmpty()) {
				throw new IOException("Invalid readiness chunk delimiter.");
			}
		}
	}

	private String line(int[] remaining) throws IOException {
		var contents = new StringBuilder();
		while (remaining[0]-- > 0) {
			int ch = input.read();
			if (ch == '\r' && remaining[0]-- > 0 && input.read() == '\n') {
				return contents.toString();
			}
			if (ch < 0 || ch == '\r' || ch == '\n') {
				break;
			}
			contents.append((char) ch);
		}
		throw new IOException("Invalid or oversized readiness headers.");
	}

	private byte[] read(int size) throws IOException {
		byte[] bytes = input.readNBytes(size);
		if (bytes.length != size) {
			throw new EOFException();
		}
		return bytes;
	}

	private static int length(String value, int radix) throws IOException {
		try {
			int length = Integer.parseUnsignedInt(value, radix);
			if (length >= 0 && length <= MAX_BODY) {
				return length;
			}
		}
		catch (NumberFormatException e) {
			// Report malformed lengths without preserving input from the listener.
		}
		throw new IOException("Invalid readiness body length.");
	}

	private static long budget(long deadline) throws IOException {
		long remaining = Math.min(deadline - System.nanoTime(), REQUEST_NANOS);
		if (remaining <= 0) {
			throw new IOException("The readiness exchange timed out.");
		}
		return remaining;
	}

	@Override
	public void close() throws IOException {
		socket.close();
	}

	record Response(int status, boolean reusable, byte[] body) {
		boolean ok() {
			return status >= 200 && status < 300;
		}
	}
}
