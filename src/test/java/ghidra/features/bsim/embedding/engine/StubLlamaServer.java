package ghidra.features.bsim.embedding.engine;

import static java.nio.file.StandardOpenOption.APPEND;
import static java.nio.file.StandardOpenOption.CREATE;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.net.BindException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/** Stand-in for the pinned server, with deterministic lifecycle controls for JVM tests. */
public final class StubLlamaServer {
	static final String OUTPUT_SUFFIX_ENV = "EBSIM_STUB_OUTPUT_SUFFIX";

	// Retain the descriptor until the JVM exits so teardown can check even an orphan.
	private static FileChannel lifetime;

	private StubLlamaServer() {
	}

	public static void main(String[] args) throws Exception {
		watchForTestStop();
		if (Boolean.getBoolean("stub.helper")) {
			Thread.sleep(60_000);
			return;
		}
		spawnTestHelper();
		List<String> flags = List.of(args);
		String outputSuffix = System.getenv().getOrDefault(OUTPUT_SUFFIX_ENV, "");
		if (flags.contains("--list-devices")) {
			String marker = System.getProperty("stub.deviceProbeMarker");
			if (marker != null) {
				Path path = Path.of(marker);
				boolean first = !Files.exists(path);
				Files.writeString(path, "probe\n", CREATE, APPEND);
				if (first && Boolean.getBoolean("stub.timeoutDeviceProbeOnce")) {
					Thread.sleep(60_000);
				}
				if (first && Boolean.getBoolean("stub.failDeviceProbeOnce")) {
					System.exit(8);
				}
			}
			if (Boolean.getBoolean("stub.failDeviceProbe")) {
				System.exit(8);
			}
			System.out.println("Available devices:");
			String libraryPath = System.getenv().getOrDefault("LD_LIBRARY_PATH", "");
			if (System.getProperty("stub.expectedLibraryPath", libraryPath).equals(libraryPath)) {
				System.out.println(System.getProperty("stub.device", "MTL0: Stub GPU") + outputSuffix);
			}
			return;
		}
		Path log = flags.contains("--log-file") ? Path.of(value(flags, "--log-file")) : null;
		Path dir = log == null ? Path.of(System.getProperty("stub.foregroundDir")) : log.getParent();
		String host = value(flags, "--host");
		int port = Integer.parseInt(value(flags, "--port"));
		String alias = value(flags, "--alias");
		String context = value(flags, "-c");
		String modelLoadLog = "load_model: loading model '" + value(flags, "-m") + "'\n";
		String bindFailureLog = "0.00.337.853 E srv  start: couldn't bind HTTP server socket, hostname: " +
			host + ", port: " + port + "\n";
		String key = System.getenv("LLAMA_API_KEY");
		if (log != null && (key == null || key.isBlank())) {
			throw new IllegalStateException("Missing stub API key");
		}
		Files.writeString(dir.resolve("stub-argv.txt"), String.join("\n", flags) + "\n", CREATE, APPEND);
		Files.writeString(dir.resolve("stub-ports.txt"), port + "\n", CREATE, APPEND);
		Files.writeString(dir.resolve("stub-library-path.txt"),
			System.getenv().getOrDefault("LD_LIBRARY_PATH", ""));
		if (Boolean.getBoolean("stub.failStart")) {
			startupLog(log, System.getProperty("stub.startError", "stub failed during startup") + outputSuffix + "\n");
			System.exit(4);
		}
		if (Boolean.getBoolean("stub.bindFail") || (Boolean.getBoolean("stub.bindFailOnce") &&
				Files.readAllLines(dir.resolve("stub-ports.txt")).size() == 1)) {
			startupLog(log, "couldn't bind HTTP server socket\n");
			System.exit(5);
		}
		Runtime.getRuntime().addShutdownHook(new Thread(() -> {
			try {
				Files.writeString(dir.resolve("stub-stopping"), "");
				Thread.sleep(Long.getLong("stub.stopDelayMillis", 0L));
				Files.writeString(dir.resolve("stub-stopped"), "");
			}
			catch (IOException e) {
				throw new IllegalStateException(e);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
		}));
		Thread.sleep(Long.getLong("stub.startDelayMillis", 0L));
		String beforeBindLog = System.getProperty("stub.beforeBindLog", "");
		if (!beforeBindLog.isEmpty()) {
			startupLog(log, beforeBindLog);
		}
		if (Files.exists(dir.resolve("stub-replace-listener"))) {
			releaseListenerDuringHealth(dir, host, port);
			return;
		}
		HttpServer server;
		try {
			server = HttpServer.create(new InetSocketAddress(host, port), 0);
		}
		catch (BindException e) {
			startupLog(log, bindFailureLog);
			System.exit(5);
			return;
		}
		server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
		AtomicLong tokens = new AtomicLong();
		AtomicLong metricsPolls = new AtomicLong();
		AtomicLong previousMetrics = new AtomicLong();
		AtomicBoolean stopActivity = new AtomicBoolean(Boolean.getBoolean("stub.activityOnStop"));
		server.createContext("/", exchange -> {
			try (exchange) {
				String path = exchange.getRequestURI().getPath();
				if (path.equals("/health")) {
					if (Boolean.getBoolean("stub.recordHealth")) {
						Files.writeString(dir.resolve("stub-health-" + port), "health\n", CREATE, APPEND);
					}
					if (Files.exists(dir.resolve("stub-fail-health"))) {
						respond(exchange, 503, "{}");
						return;
					}
					boolean logBindFailure = Files.exists(dir.resolve("stub-bind-failure-during-health"));
					if (logBindFailure || Files.exists(dir.resolve("stub-log-model-during-health"))) {
						startupLog(log, logBindFailure ? bindFailureLog : modelLoadLog);
						try {
							Thread.sleep(400);
						}
						catch (InterruptedException e) {
							Thread.currentThread().interrupt();
							return;
						}
					}
					if (Files.exists(dir.resolve("stub-unresponsive")) ||
							Files.exists(dir.resolve("stub-health-unresponsive"))) {
						Files.writeString(dir.resolve("stub-health-failed"), "health\n", CREATE, APPEND);
						delayResponse();
					}
					if (Files.exists(dir.resolve("stub-chunked-health"))) {
						exchange.sendResponseHeaders(200, 0);
						exchange.getResponseBody().write("{}".getBytes(StandardCharsets.US_ASCII));
					}
					else {
						respond(exchange, 200, "{}");
					}
					return;
				}
				if (path.equals("/v1/embeddings") && Boolean.getBoolean("stub.recordHealth")) {
					Files.writeString(dir.resolve("stub-embedding-" + port), "embedding\n", CREATE, APPEND);
				}
				String expected = key == null ? null : "Bearer " + key;
				if (!Files.exists(dir.resolve("stub-ignore-key")) &&
						!Objects.equals(expected, exchange.getRequestHeaders().getFirst("Authorization"))) {
					respond(exchange, 401, "{}");
					return;
				}
				switch (path) {
					case "/v1/models" -> respond(exchange, 200, "{\"data\":[{\"id\":\"" + alias + "\"}]}");
					case "/props" -> respond(exchange, 200, "{\"n_ctx\":" + context + "}");
					case "/tokenize" -> {
						if (!Boolean.getBoolean("stub.longTokens")) {
							respond(exchange, 404, "{}");
							return;
						}
						Files.writeString(dir.resolve("stub-tokenizations"), "tokens\n", CREATE, APPEND);
						if (Files.exists(dir.resolve("stub-tokenize-eof"))) {
							return;
						}
						String input = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
						String special = input.contains("\"add_special\":true") ? "2," : "";
						respond(exchange, 200, "{\"tokens\":[" + special + "1,".repeat(32769) + "1]}");
					}
					case "/v1/embeddings" -> {
						tokens.incrementAndGet();
						Path hold = dir.resolve("stub-hold-embedding");
						if (Files.exists(hold)) {
							Files.writeString(dir.resolve("stub-embedding-entered"), "");
							while (Files.exists(hold)) {
								try {
									Thread.sleep(25);
								}
								catch (InterruptedException e) {
									Thread.currentThread().interrupt();
									return;
								}
							}
						}
						if (Files.exists(dir.resolve("stub-malformed-embedding"))) {
							respond(exchange, 200, "{\"data\":[{\"embedding\":[\"1\"]}]}");
							return;
						}
						if (Files.exists(dir.resolve("stub-drop-embedding"))) {
							exchange.close();
							System.exit(6);
						}
						if (Boolean.getBoolean("stub.wedgeDuringEmbedding")) {
							Files.createFile(dir.resolve("stub-unresponsive"));
							delayResponse(40);
						}
						if (Files.exists(dir.resolve("stub-reject-embeddings"))) {
							respond(exchange, 401, "{\"error\":\"" + key + "\"}");
							return;
						}
						int count = 1;
						int probeCount = Integer.getInteger("stub.probeCount", 0);
						String input = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
						if (probeCount > 0 && input.contains("probe_")) {
							count = probeCount;
							Files.writeString(dir.resolve("stub-fingerprint"), "probe\n", CREATE, APPEND);
							Path delay = dir.resolve("stub-fingerprint-delay");
							if (Files.exists(delay)) {
								delayResponse(Integer.parseInt(Files.readString(delay)));
							}
						}
						else if (Files.exists(dir.resolve("stub-batch-eof"))) {
							boolean batch = input.contains("\"input\":[\"");
							Files.writeString(dir.resolve("stub-batches"), batch ? "batch\n" : "single\n", CREATE, APPEND);
							if (batch) {
								return;
							}
						}
						if (Files.exists(dir.resolve("stub-tokenize-eof"))) {
							boolean raw = input.contains("a".repeat(Integer.parseInt(context)));
							Files.writeString(dir.resolve("stub-long-inputs"), raw ? "raw\n" : "cut\n", CREATE, APPEND);
							if (raw && Files.exists(dir.resolve("stub-reject-long"))) {
								respond(exchange, 400, "{\"error\":\"Input exceeds the available context size\"}");
								return;
							}
						}
						String vector = "{\"embedding\":[1,0,0,0]}";
						respond(exchange, 200, "{\"data\":[" + (vector + ",").repeat(count - 1) + vector + "]}");
					}
					case "/metrics" -> {
						if (Boolean.getBoolean("stub.holdIdleConfirmation")) {
							long now = System.nanoTime();
							long previous = previousMetrics.getAndSet(now);
							// The regular poll waits at least one second in this fixture.
							if (previous != 0 && now - previous < TimeUnit.MILLISECONDS.toNanos(900)) {
								Files.writeString(dir.resolve("stub-idle-confirmation"), "");
								try {
									while (!Files.exists(dir.resolve("stub-release-idle-confirmation"))) {
										Thread.sleep(10);
									}
								}
								catch (InterruptedException e) {
									Thread.currentThread().interrupt();
									return;
								}
							}
						}
						if (Files.exists(dir.resolve("stub-unresponsive"))) {
							delayResponse();
						}
						if (Files.exists(dir.resolve("stub-slow-metrics"))) {
							delayResponse();
							Files.writeString(dir.resolve("stub-slow-metrics-done"), "metrics\n", CREATE, APPEND);
						}
						if (Boolean.getBoolean("stub.failMetrics")) {
							respond(exchange, 503, "{}");
							return;
						}
						boolean published = Files.exists(dir.resolve("engine.properties"));
						if ((metricsPolls.incrementAndGet() >= 4 || !published) &&
								stopActivity.getAndSet(false)) {
							tokens.incrementAndGet();
							Files.writeString(dir.resolve("stub-stop-activity"), Boolean.toString(published));
						}
						respond(exchange, 200, """
							llamacpp:prompt_tokens_total %d
							llamacpp:n_decode_total %d
							llamacpp:requests_processing %d
							llamacpp:requests_deferred 0
							""".formatted(tokens.get(), tokens.get(), Boolean.getBoolean("stub.processing") ? 1 : 0));
					}
					case "/test/exit" -> {
						if (Boolean.getBoolean("stub.allowExit") && exchange.getRequestMethod().equals("POST")) {
							respond(exchange, 200, "{}");
							exchange.close();
							System.exit(Integer.getInteger("stub.exitCode", 6));
						}
						respond(exchange, 404, "{}");
					}
					default -> respond(exchange, 404, "{}");
				}
			}
		});
		server.start();
		Files.writeString(dir.resolve("stub-bound.txt"), server.getAddress().getAddress().getHostAddress());
		String device = System.getProperty("stub.startupDevice",
			flags.contains("-ngl") ? "CPU" : System.getProperty("stub.device", "MTL0: Stub GPU"));
		String deviceLog = "";
		if (device.equals("CPU")) {
			deviceLog = "sched_reserve:        CPU compute buffer size =     8.00 MiB\n";
		}
		else if (!device.isEmpty() && !device.equals("CPU-buffer-only")) {
			String[] name = device.split(": ", 2);
			deviceLog = "llama_prepare_model_devices: using device " + name[0] + " (" + name[1] +
				") (unknown id) - 100 MiB free\n";
		}
		if (device.equals("CPU") || flags.contains("-ngl")) {
			deviceLog += "load_tensors: offloaded 0/29 layers to GPU\n";
		}
		else if (device.startsWith("MTL")) {
			deviceLog += "load_tensors: offloaded 29/29 layers to GPU\n" +
				"sched_reserve:       MTL0 compute buffer size =   224.00 MiB\n";
		}
		if (device.startsWith("MTL") || device.equals("CPU-buffer-only")) {
			deviceLog += "sched_reserve:        CPU compute buffer size =     8.00 MiB\n";
		}
		if (log == null) {
			System.out.println("stub-native-output stdout");
			System.err.println("stub-native-output stderr");
		}
		int announcedPort = Files.exists(dir.resolve("stub-announce-wrong-port")) ?
			(port == 65535 ? port - 1 : port + 1) : port;
		if (Files.exists(dir.resolve("stub-log-model-before-listening"))) {
			startupLog(log, modelLoadLog);
		}
		boolean pinnedListener = Boolean.getBoolean("stub.pinnedListener");
		String listenerHost = pinnedListener && host.contains(":") ? "[" + host + "]" : host;
		String listenAddress = "http://" + listenerHost + ":" + announcedPort;
		String listenerPrefix = pinnedListener ?
			"0.00.755.247 I srv" + System.getProperty("stub.pinnedListenerSpacing", "  ") + "server_on_li: " : "";
		String startup = System.getProperty("stub.startupDeviceLog", deviceLog)
			.replace("{listen-address}", listenAddress);
		startupLog(log, startup + listenerPrefix + "listening on " + listenAddress + "\n" +
			System.getProperty("stub.afterListeningLog", ""));
	}

	private static void spawnTestHelper() throws Exception {
		String stop = System.getProperty("stub.helperStop");
		if (stop == null) {
			return;
		}
		String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
		var builder = new ProcessBuilder(java, "-XX:ActiveProcessorCount=2", "-Dstub.helper=true",
			"-Dstub.stopFile=" + stop, "-Djava.io.tmpdir=" + System.getProperty("java.io.tmpdir"),
			"-cp", System.getProperty("java.class.path"), StubLlamaServer.class.getName())
			.redirectError(ProcessBuilder.Redirect.DISCARD).redirectOutput(ProcessBuilder.Redirect.DISCARD);
		builder.environment().remove("LLAMA_API_KEY");
		Process helper = builder.start();
		Files.writeString(Path.of(System.getProperty("stub.helperPid")), Long.toString(helper.pid()));
		Thread.sleep(500);
	}

	private static void releaseListenerDuringHealth(Path dir, String host, int port) throws Exception {
		try (var listener = new ServerSocket()) {
			listener.setReuseAddress(true);
			listener.bind(new InetSocketAddress(host, port));
			System.out.println("listening on http://" + host + ":" + port);
			try (var connection = listener.accept()) {
				var reader = new java.io.BufferedReader(new java.io.InputStreamReader(
					connection.getInputStream(), StandardCharsets.US_ASCII));
				for (String line; (line = reader.readLine()) != null && !line.isEmpty();) {
					// Read through the end of the health request headers.
				}
				listener.close();
				Files.createFile(dir.resolve("stub-listener-released"));
				while (!Files.exists(dir.resolve("stub-release-health"))) {
					Thread.sleep(10);
				}
				connection.getOutputStream().write(
					"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
						.getBytes(StandardCharsets.US_ASCII));
			}
		}
		Thread.sleep(30_000);
	}

	private static void startupLog(Path log, String text) throws IOException {
		if (log == null) {
			System.out.print(text);
		}
		else {
			Files.writeString(log, text);
		}
	}

	private static void watchForTestStop() throws IOException {
		String option = System.getProperty("stub.stopFile");
		if (option == null) {
			return;
		}
		Path stop = Path.of(option);
		lifetime = FileChannel.open(lifetimeFile(stop), CREATE, WRITE);
		lifetime.lock();
		if (Files.exists(stop)) {
			System.exit(6);
		}
		Thread.ofVirtual().start(() -> {
			while (!Files.exists(stop)) {
				try {
					Thread.sleep(25);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					return;
				}
			}
			System.exit(6);
		});
	}

	static Path lifetimeFile(Path stopFile) {
		return stopFile.resolveSibling("stub.lock");
	}

	private static void delayResponse() throws IOException {
		delayResponse(5);
	}

	private static void delayResponse(int seconds) throws IOException {
		try {
			TimeUnit.SECONDS.sleep(seconds);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException("Stub response interrupted", e);
		}
	}

	private static String value(List<String> flags, String name) {
		return flags.get(flags.indexOf(name) + 1);
	}

	private static void respond(HttpExchange exchange, int status, String body) throws IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		exchange.sendResponseHeaders(status, bytes.length);
		try (var output = exchange.getResponseBody()) {
			output.write(bytes);
		}
	}
}
