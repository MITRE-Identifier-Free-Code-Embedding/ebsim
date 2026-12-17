package ghidra.features.bsim.embedding.engine;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.channels.FileChannel;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.sun.net.httpserver.HttpServer;

import ghidra.features.bsim.embedding.engine.ManifestFile.Kind;

class EngineFilesTest {
	@Test
	void downloadsFromPublicHostsByArtifactKindAndHonorsACustomMirror() {
		HttpClient client = HttpClient.newHttpClient();
		var defaults = new Downloader(client, EngineDefaults.DEFAULT_BASE_URL, cache.downloads());
		assertEquals("https://huggingface.co/the-mitre-corporation/" +
			"BUSTA-IFCE-Qwen3-0.6B-GGUF/resolve/main/" + MODEL_NAME,
			defaults.artifactUrl(modelFile));
		assertEquals("https://github.com/MITRE-Identifier-Free-Code-Embedding/ebsim/" +
			"releases/download/v1.4.0/" + SERVER_NAME, defaults.artifactUrl(serverFile));
		assertEquals("https://github.com/MITRE-Identifier-Free-Code-Embedding/ebsim/" +
			"releases/download/v1.4.0/" + PART_NAME, defaults.artifactUrl(partFile));
		var mirror = new Downloader(client, "https://mirror.example.test/artifacts/", cache.downloads());
		assertEquals("https://mirror.example.test/artifacts/" + MODEL_NAME,
			mirror.artifactUrl(modelFile));
		assertEquals("https://mirror.example.test/artifacts/" + SERVER_NAME,
			mirror.artifactUrl(serverFile));
	}

	@ParameterizedTest
	@ValueSource(ints = { 0777, 0770, 01777, 0700 })
	void checksRealCacheAncestorPermissions(int mode) throws IOException {
		Path ancestor = cacheAncestorFixture();
		try {
			Path cache = ancestor.resolve("cache");
			long serviceUid = Integer.toUnsignedLong((int) Files.getAttribute(ancestor, "unix:uid"));
			Files.setAttribute(ancestor, "unix:mode", mode);
			if (mode == 0777 || mode == 0770) {
				IOException error = assertThrows(IOException.class,
					() -> EngineFiles.checkCacheAncestors(cache, serviceUid));
				assertTrue(error.getMessage().contains("cache ancestor must be sticky"), error.getMessage());
			}
			else {
				assertDoesNotThrow(() -> EngineFiles.checkCacheAncestors(cache, serviceUid));
			}
		}
		finally {
			Files.delete(ancestor);
		}
	}

	@Test
	void rejectsForeignOwnedCacheAncestorWithoutSharedWrites() throws IOException {
		Path ancestor = cacheAncestorFixture();
		try {
			Path cache = ancestor.resolve("cache");
			long serviceUid = Integer.toUnsignedLong((int) Files.getAttribute(ancestor, "unix:uid"));
			Files.setAttribute(ancestor, "unix:mode", 0755);
			IOException error = assertThrows(IOException.class, () ->
				EngineFiles.checkCacheAncestors(cache, serviceUid, path -> {
					var attrs = new HashMap<>(Files.readAttributes(path, "unix:mode,uid,isDirectory", NOFOLLOW_LINKS));
					if (path.equals(ancestor)) {
						attrs.put("uid", serviceUid == 12345 ? 12346 : 12345);
					}
					return attrs;
				}));
			assertTrue(error.getMessage().contains("cache ancestor must be owned by root or the service UID"),
				error.getMessage());
		}
		finally {
			Files.delete(ancestor);
		}
	}

	private static Path cacheAncestorFixture() throws IOException {
		assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("unix"));
		// The CI workspace may have writable non-sticky ancestors, unlike the system /tmp.
		return Files.createTempDirectory(Path.of("/tmp").toRealPath(), "ebsim-cache-ancestry-");
	}

	@Test
	void listingMissingArtifactsCreatesNoAcquisitionLocks() throws Exception {
		files.missing(BUILD, QUANT);
		assertFalse(Files.exists(cache.root().resolve("engine").resolve(TAG + ".acquire.lock")));
		assertFalse(Files.exists(cachedModel().resolveSibling(MODEL_NAME + ".acquire.lock")));
	}

	@Test
	void listingOmitsArchivesConsumedByAnInstallPublishedDuringTheScan() throws Exception {
		Files.createDirectories(cache.downloads());
		Files.write(cache.downloads().resolve(SERVER_NAME), server);
		Files.write(cache.downloads().resolve(PART_NAME), part);
		Files.write(cachedModel(), MODEL);
		var checks = new AtomicInteger();
		assertEquals(List.of(), files.missing(BUILD, QUANT, () -> {
			if (checks.incrementAndGet() == 2) {
				try {
					files.engineFolder(BUILD, DownloadConsent.NEVER, QUIET, () -> false);
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
			}
			return false;
		}));
		assertTrue(Files.exists(cache.engineDir(TAG, BUILD).resolve("verified-from.properties")));
	}
	private static final String QUANT = "F16";
	private static final String MODEL_NAME = "model.gguf";
	private static final String SERVER_NAME = "server.zip";
	private static final String PART_NAME = "runtime.zip";
	private static final byte[] MODEL = "synthetic model bytes".getBytes(UTF_8);
	private static final EngineBuild BUILD =
		new EngineBuild("linux", "x64", "cuda-test", EngineBuild.Accelerator.CUDA);
	private static final ProgressListener QUIET = (name, done, total) -> {};
	private static final String TAG = "b-test";

	@TempDir Path tmp;
	private EngineCache cache;
	private Path local;
	private EngineFiles files;
	private EngineSettings settings;
	private EngineManifest manifest;
	private HttpServer mirror;
	private byte[] server;
	private byte[] part;
	private ManifestFile serverFile;
	private ManifestFile partFile;
	private ManifestFile modelFile;
	private final AtomicInteger requests = new AtomicInteger();
	private final AtomicReference<String> range = new AtomicReference<>();
	private boolean ignoreRange;
	private int invalidResumeStatus;
	private byte[] servedModel = MODEL;

	@BeforeEach
	void setup() throws Exception {
		tmp = tmp.toRealPath();
		cache = new EngineCache(tmp.resolve("cache"));
		local = Files.createDirectory(tmp.resolve("local"));
		server = zip(Map.of("engine/llama-server", "server"));
		part = zip(Map.of("runtime/libcuda.so", "runtime"));
		serverFile = pin(SERVER_NAME, Kind.SERVER, server, List.of(PART_NAME));
		partFile = pin(PART_NAME, Kind.SERVER_PART, part, List.of());
		modelFile = pin(MODEL_NAME, Kind.MODEL, MODEL, List.of());
		mirror = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		mirror.createContext("/ifce/ebsim/v2/", exchange -> {
			requests.incrementAndGet();
			String name = exchange.getRequestURI().getRawPath().substring("/ifce%2Febsim/v2/".length());
			byte[] body = switch (name) {
				case SERVER_NAME -> server;
				case PART_NAME -> part;
				default -> servedModel;
			};
			String header = exchange.getRequestHeaders().getFirst("Range");
			range.set(header);
			int offset = header == null || ignoreRange ? 0 :
				Integer.parseInt(header.substring("bytes=".length(), header.length() - 1));
			if (offset != 0 && invalidResumeStatus == 416) {
				exchange.sendResponseHeaders(416, -1);
				exchange.close();
				return;
			}
			if (offset != 0) {
				exchange.getResponseHeaders().set("Content-Range",
					"bytes " + (offset + (invalidResumeStatus == 206 ? 1 : 0)) + "-" + (body.length - 1) + "/" + body.length);
			}
			exchange.sendResponseHeaders(offset == 0 ? 200 : 206, body.length - offset);
			try (var out = exchange.getResponseBody()) {
				out.write(body, offset, body.length - offset);
			}
		});
		mirror.start();
		settings = new EngineSettings(
			"http://127.0.0.1:" + mirror.getAddress().getPort() + "/ifce%2Febsim/v2",
			local, cache.root(), null, false, 15, 32768);
		manifest = new EngineManifest(2, "test-model", TAG, MODEL_NAME,
			List.of(partFile, modelFile, serverFile));
		files = new EngineFiles(settings, cache, manifest, HttpClient.newHttpClient());
	}

	@AfterEach
	void stopMirror() {
		if (mirror != null) {
			mirror.stop(0);
		}
	}

	@Test
	void folderFileIsUsedWithoutDownloading() throws Exception {
		Path source = Files.write(local.resolve(MODEL_NAME), MODEL);
		Files.write(cachedModel(), new byte[] {0});
		assertEquals(source, model(DownloadConsent.NEVER));
		assertEquals(0, requests.get());
	}

	@Test
	void folderFileWithWrongChecksumIsRefusedNamingTheFile() throws Exception {
		Files.write(local.resolve(MODEL_NAME), new byte[MODEL.length]);
		Files.write(cachedModel(), MODEL);
		IOException error = assertThrows(IOException.class, () -> model(DownloadConsent.ALLOW));
		assertTrue(error.getMessage().contains(MODEL_NAME));
		assertEquals(0, requests.get());
	}

	@Test
	void cachedFileIsUsedAndReverified() throws Exception {
		Path cached = Files.write(cachedModel(), MODEL);
		assertEquals(cached, model(DownloadConsent.NEVER));
		Files.write(cached, new byte[MODEL.length]);
		assertThrows(IOException.class, () -> model(DownloadConsent.NEVER));
		assertEquals(0, requests.get());
	}

	@Test
	void consentListsMissingFilesAndTheirTotalSize() throws Exception {
		Files.write(local.resolve(MODEL_NAME), MODEL);
		assertEquals(List.of(serverFile, partFile), files.missing(BUILD, QUANT));
		AtomicInteger confirmations = new AtomicInteger();
		files.engineFolder(BUILD, (missing, total) -> {
			assertEquals(0, requests.get());
			assertEquals(List.of(serverFile, partFile), missing);
			assertEquals(server.length + part.length, total);
			confirmations.incrementAndGet();
			return true;
		}, QUIET, () -> false);
		assertEquals(1, confirmations.get());
		assertEquals(2, requests.get());
		assertEquals(List.of(), files.missing(BUILD, QUANT));
	}

	@Test
	void declinedConsentDownloadsNothing() {
		assertThrows(IOException.class, () -> model((missing, bytes) -> false));
		assertEquals(0, requests.get());
	}

	@Test
	void declinedEngineApprovalIdentifiesTheBuildBeingPrepared() {
		IOException error = assertThrows(IOException.class,
			() -> files.engineFolder(BUILD, DownloadConsent.NEVER, QUIET, () -> false));
		assertTrue(error.getMessage().startsWith("Could not prepare " + SERVER_NAME + ": "),
			error::getMessage);
		assertTrue(error.getMessage().contains("Download approval needed"));
		assertEquals(0, requests.get());
	}

	@Test
	void neverConsentFailsWithMessageNamingConfigureDatabaseAndAllowDownload() {
		IOException error = assertThrows(IOException.class, () -> model(DownloadConsent.NEVER));
		assertTrue(error.getMessage().contains(MODEL_NAME));
		assertTrue(error.getMessage().contains("Configure Database"));
		assertTrue(error.getMessage().contains("--allow-download"));
	}

	@Test
	void modelDownloadsIntoItsDestinationFolderBeforePublication() throws Exception {
		Path target = cachedModel();
		files.modelPath(QUANT, DownloadConsent.ALLOW, (name, done, total) -> {
			try (var children = Files.list(target.getParent())) {
				assertTrue(children.anyMatch(path -> path.getFileName().toString().endsWith(".part")));
				assertFalse(Files.exists(target));
			}
			catch (IOException e) {
				throw new java.io.UncheckedIOException(e);
			}
		}, () -> false);
		assertArrayEquals(MODEL, Files.readAllBytes(target));
		try (var children = Files.list(target.getParent())) {
			assertFalse(children.anyMatch(path -> path.toString().endsWith(".part") ||
				path.toString().endsWith(".publish")));
		}
	}

	@Test
	void cachedModelLookupSweepsOnlyOldOwnedScratchFiles() throws Exception {
		Path target = cachedModel();
		Files.createDirectories(target.getParent());
		Files.createDirectories(cache.downloads());
		Files.createFile(cache.downloads().resolve(MODEL_NAME + ".acquire.lock"));
		Files.write(target, MODEL);
		FileTime old = FileTime.from(Instant.now().minus(Duration.ofDays(2)));
		Path stalePart = Files.write(cache.downloads().resolve(MODEL_NAME + ".12.part"), MODEL);
		Path stalePublish = Files.write(target.resolveSibling(MODEL_NAME + ".13.publish"), MODEL);
		Path unrelated = Files.write(target.resolveSibling("unrelated.14.publish"), MODEL);
		Path outside = Files.write(local.resolve(MODEL_NAME + ".15.publish"), MODEL);
		for (Path path : List.of(stalePart, stalePublish, unrelated, outside)) {
			Files.setLastModifiedTime(path, old);
		}
		Path recent = Files.write(target.resolveSibling(MODEL_NAME + ".16.part"), MODEL);
		assertEquals(target, model(DownloadConsent.NEVER));
		assertFalse(Files.exists(stalePart));
		assertFalse(Files.exists(stalePublish));
		assertTrue(Files.exists(recent));
		assertTrue(Files.exists(unrelated));
		assertTrue(Files.exists(outside));
		assertEquals(0, requests.get());
		Files.setLastModifiedTime(recent, old);
		assertEquals(target, model(DownloadConsent.NEVER));
		assertTrue(Files.exists(recent));
	}

	@Test
	void cacheSweepFailureDoesNotBlockAcquisition() throws Exception {
		Path target = cachedModel();
		Files.write(target, MODEL);
		Files.createDirectories(cache.downloads().resolve(MODEL_NAME + ".acquire.lock"));
		Path stale = Files.write(cache.downloads().resolve(MODEL_NAME + ".42.part"), MODEL);
		Files.setLastModifiedTime(stale, FileTime.from(Instant.now().minus(Duration.ofDays(2))));
		var warnings = new ArrayList<String>();
		Logger log = Logger.getLogger(EngineFiles.class.getName());
		boolean previousUseParentHandlers = log.getUseParentHandlers();
		try (var capture = captureLogs(Level.WARNING, record -> warnings.add(record.getMessage()))) {
			assertFalse(log.getUseParentHandlers(), "Captured warnings must stay with the test");
			assertEquals(target, model(DownloadConsent.NEVER));
		}
		assertEquals(previousUseParentHandlers, log.getUseParentHandlers());
		assertEquals(1, warnings.size());
		assertTrue(warnings.getFirst().startsWith(
			"Could not clean some abandoned built-in engine cache files ("));
		assertEquals(0, requests.get());
	}

	@Test
	void cancelledSweepRetriesTheSameCacheRoot() throws Exception {
		Path target = Files.write(cachedModel(), MODEL);
		Path first = staleDownloadScratch(cache, MODEL_NAME);
		Path later = staleDownloadScratch(cache, SERVER_NAME);
		assertThrows(CancellationException.class, () -> files.modelPath(QUANT,
			DownloadConsent.NEVER, QUIET, () -> !Files.exists(first)));
		assertFalse(Files.exists(first));
		assertTrue(Files.exists(later));
		assertEquals(target, model(DownloadConsent.NEVER));
		assertFalse(Files.exists(later));
	}

	@Test
	void sweepIsSharedByInstancesButIndependentForDifferentCacheRoots() throws Exception {
		Files.write(local.resolve(MODEL_NAME), MODEL);
		EngineCache secondCache = new EngineCache(tmp.resolve("second-cache"));
		Path first = staleDownloadScratch(cache, MODEL_NAME);
		Path second = staleDownloadScratch(secondCache, MODEL_NAME);

		new EngineFiles(settings, cache, manifest, HttpClient.newHttpClient())
			.modelPath(QUANT, DownloadConsent.NEVER, QUIET, () -> false);
		assertFalse(Files.exists(first));
		Path later = staleDownloadScratch(cache, MODEL_NAME);
		new EngineFiles(settings, cache, manifest, HttpClient.newHttpClient())
			.modelPath(QUANT, DownloadConsent.NEVER, QUIET, () -> false);
		assertTrue(Files.exists(later));

		new EngineFiles(settings, secondCache, manifest, HttpClient.newHttpClient())
			.modelPath(QUANT, DownloadConsent.NEVER, QUIET, () -> false);
		assertFalse(Files.exists(second));
	}

	@Test
	void cacheSweepDoesNotCreateLocksForBuildsItDoesNotAcquire() throws Exception {
		Path engine = cache.engineDir(TAG, BUILD);
		Files.createDirectories(engine.getParent());
		Files.write(cachedModel(), MODEL);
		model(DownloadConsent.NEVER);
		assertFalse(Files.exists(engine.resolveSibling(engine.getFileName() + ".acquire.lock")));
	}

	@Test
	void uncheckedLockFailureLogsItsClassAndTheSweepContinues() throws Exception {
		Path target = Files.write(cachedModel(), MODEL);
		Path skipped = staleDownloadScratch(cache, MODEL_NAME);
		Path later = staleDownloadScratch(cache, SERVER_NAME);
		var warnings = new ArrayList<String>();
		try (var capture = captureLogs(Level.WARNING, record -> warnings.add(record.getMessage()));
			 var channel = FileChannel.open(cache.downloads().resolve(MODEL_NAME + ".acquire.lock"),
				java.nio.file.StandardOpenOption.WRITE);
			 var held = channel.lock()) {
			assertEquals(target, model(DownloadConsent.NEVER));
			assertTrue(Files.exists(skipped));
			assertFalse(Files.exists(later));
			assertEquals(1, warnings.size());
			assertTrue(warnings.getFirst().contains("OverlappingFileLockException"));
			assertFalse(warnings.getFirst().contains(cache.root().toString()));
		}
	}

	private static AutoCloseable captureLogs(Level level, Consumer<LogRecord> capture) {
		Logger log = Logger.getLogger(EngineFiles.class.getName());
		Level previous = log.getLevel();
		boolean previousUseParentHandlers = log.getUseParentHandlers();
		var handler = new Handler() {
			@Override
			public void publish(LogRecord record) {
				if (record.getLevel().equals(level)) {
					capture.accept(record);
				}
			}

			@Override
			public void flush() {}

			@Override
			public void close() {}
		};
		log.setLevel(level);
		log.setUseParentHandlers(false);
		log.addHandler(handler);
		return () -> {
			log.removeHandler(handler);
			log.setLevel(previous);
			log.setUseParentHandlers(previousUseParentHandlers);
		};
	}

	private static Path staleDownloadScratch(EngineCache root, String name) throws IOException {
		Files.createDirectories(root.downloads());
		Path lock = root.downloads().resolve(name + ".acquire.lock");
		if (!Files.exists(lock)) {
			Files.createFile(lock);
		}
		Path scratch = Files.write(root.downloads().resolve(name + ".91.part"), MODEL);
		Files.setLastModifiedTime(scratch, FileTime.from(Instant.now().minus(Duration.ofDays(2))));
		return scratch;
	}

	@Test
	void cacheSweepRemovesAbandonedStartAndPortFilesFromUnusedRuns() throws Exception {
		Path target = cachedModel();
		Files.write(target, MODEL);
		Path abandoned = Files.createDirectories(cache.runDir("abandoned"));
		Path recent = Files.createDirectories(cache.runDir("recent"));
		Path live = Files.createDirectories(cache.runDir("live"));
		FileTime old = FileTime.from(Instant.now().minus(StartLock.STALE_AFTER).minusSeconds(1));
		for (Path run : List.of(abandoned, recent, live)) {
			Files.writeString(run.resolve("start.lock"), run.equals(recent) ? Instant.now().toString() : old.toString());
		}
		var record = new ghidra.features.bsim.embedding.engine.launcher.PortFile.Record(12345,
			"test-key", MODEL_NAME, "a".repeat(64), BUILD.id(), "CPU", 1, 1,
			"aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa");
		Path abandonedPort = abandoned.resolve("engine.properties");
		ghidra.features.bsim.embedding.engine.launcher.PortFile.write(abandonedPort, record);
		Files.setLastModifiedTime(abandonedPort, old);
		try (var held = ghidra.features.bsim.embedding.engine.launcher.AliveLock.hold(live)) {
			Path livePort = live.resolve("engine.properties");
			ghidra.features.bsim.embedding.engine.launcher.PortFile.write(livePort, record);
			Files.setLastModifiedTime(livePort, old);
			assertEquals(target, model(DownloadConsent.NEVER));
			assertFalse(Files.exists(abandoned.resolve("start.lock")));
			assertFalse(Files.exists(abandonedPort));
			assertTrue(Files.exists(recent.resolve("start.lock")));
			assertTrue(Files.exists(live.resolve("start.lock")));
			assertTrue(Files.exists(livePort));
			assertTrue(Files.exists(live.resolve("alive.lock")));
		}
	}

	@Test
	void aReaderThatOutlivesCancellationCannotHandOffItsPartial() throws Exception {
		CountDownLatch callback = new CountDownLatch(1);
		CountDownLatch release = new CountDownLatch(1);
		AtomicBoolean cancelled = new AtomicBoolean();
		try (var callers = java.util.concurrent.Executors.newSingleThreadExecutor()) {
			var first = callers.submit(() -> assertThrows(CancellationException.class, () ->
				files.modelPath(QUANT, DownloadConsent.ALLOW, (name, done, total) -> {
					if (done == total) {
						callback.countDown();
						// Wait even after interruption, as a stalled body reader can.
						while (release.getCount() != 0) {
							try {
								release.await();
							}
							catch (InterruptedException ignored) {
							}
						}
					}
				}, cancelled::get)));
			try {
				assertTrue(callback.await(5, java.util.concurrent.TimeUnit.SECONDS));
				cancelled.set(true);
				first.get(3, java.util.concurrent.TimeUnit.SECONDS);
				assertArrayEquals(MODEL, Files.readAllBytes(model(DownloadConsent.ALLOW)));
				assertEquals(2, requests.get());
			}
			finally {
				release.countDown();
			}
		}
	}

	@Test
	void checksumMismatchDeletesThePartAndRefuses() throws Exception {
		servedModel = new byte[MODEL.length];
		IOException error = assertThrows(IOException.class, () -> model(DownloadConsent.ALLOW));
		assertTrue(error.getMessage().contains(MODEL_NAME));
		assertFalse(Files.exists(cachedModel()));
		try (var parts = Files.list(cache.downloads())) {
			assertFalse(parts.anyMatch(path -> path.getFileName().toString().endsWith(".part")));
		}
	}

	@Test
	void resumesAPartialDownloadWithRange() throws Exception {
		stalePart();
		assertArrayEquals(MODEL, Files.readAllBytes(model(DownloadConsent.ALLOW)));
		assertEquals("bytes=5-", range.get());
		assertEquals(1, requests.get());
	}

	@Test
	void resumesAcrossACrossHostRedirectWithoutCredentials() throws Exception {
		stalePart();
		var redirected = new AtomicReference<com.sun.net.httpserver.Headers>();
		HttpServer target = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		target.createContext("/artifact", exchange -> {
			redirected.set(exchange.getRequestHeaders());
			exchange.getResponseHeaders().set("Content-Range", "bytes 5-" + (MODEL.length - 1) +
				"/" + MODEL.length);
			exchange.sendResponseHeaders(206, MODEL.length - 5);
			try (var out = exchange.getResponseBody()) {
				out.write(MODEL, 5, MODEL.length - 5);
			}
		});
		target.start();
		try {
			mirror.createContext("/redirect/", exchange -> {
				exchange.getResponseHeaders().set("Location",
					"http://localhost:" + target.getAddress().getPort() + "/artifact");
				exchange.getResponseHeaders().set("Set-Cookie", "mirror=private; Path=/");
				exchange.sendResponseHeaders(302, -1);
				exchange.close();
			});
			var client = BuiltinEngineResolver.downloadClient();
			assertArrayEquals(MODEL, Files.readAllBytes(
				new EngineFiles(new EngineSettings("http://127.0.0.1:" +
					mirror.getAddress().getPort() + "/redirect", local, cache.root(), null, false,
					15, 32768), cache, manifest, client).modelPath(QUANT, DownloadConsent.ALLOW,
						QUIET, () -> false)));
			assertEquals(HttpClient.Redirect.NORMAL, client.followRedirects());
			assertEquals("bytes=5-", redirected.get().getFirst("Range"));
			assertNull(redirected.get().getFirst("Authorization"));
			assertNull(redirected.get().getFirst("Cookie"));
			assertNull(redirected.get().getFirst("Proxy-Authorization"));
		}
		finally {
			target.stop(0);
		}
	}

	@Test
	void serverIgnoringRangeRestartsFromZero() throws Exception {
		stalePart();
		ignoreRange = true;
		assertArrayEquals(MODEL, Files.readAllBytes(model(DownloadConsent.ALLOW)));
		assertEquals("bytes=5-", range.get());
		assertEquals(1, requests.get());
	}

	@Test
	void rejectedResumeRestartsWithoutRange() throws Exception {
		for (int status : List.of(416, 206)) {
			invalidResumeStatus = status;
			requests.set(0);
			Files.deleteIfExists(cachedModel());
			stalePart();
			assertArrayEquals(MODEL, Files.readAllBytes(model(DownloadConsent.ALLOW)));
			assertNull(range.get());
			assertEquals(2, requests.get());
		}
	}

	@Test
	void immediatelyReclaimsExactPartsAndRemovesOrphansAfterSuccess() throws Exception {
		Files.createDirectories(cache.downloads());
		Path otherFile = Files.write(cache.downloads().resolve(MODEL_NAME + ".other.1.part"),
			new byte[] {0});
		Files.setLastModifiedTime(otherFile, FileTime.from(Instant.now().minusSeconds(180)));
		Path recent = Files.write(cache.downloads().resolve(MODEL_NAME + ".2.part"),
			java.util.Arrays.copyOf(MODEL, 5));
		Path orphan = Files.write(cache.downloads().resolve(MODEL_NAME + ".3.part"), new byte[] {0});
		List<Long> offsets = new ArrayList<>();
		assertArrayEquals(MODEL, Files.readAllBytes(files.modelPath(QUANT, DownloadConsent.ALLOW,
			(name, done, total) -> {
				assertEquals(MODEL_NAME, name);
				assertEquals(MODEL.length, total);
				offsets.add(done);
			}, () -> false)));
		assertEquals("bytes=5-", range.get());
		assertEquals(5L, offsets.getFirst());
		assertEquals(MODEL.length, offsets.getLast());
		assertFalse(Files.exists(recent));
		assertFalse(Files.exists(orphan));
		assertTrue(Files.exists(otherFile));
	}

	@Test
	void cancelsDuringExtractionAndCleansTemporaryFolders() throws Exception {
		Files.write(local.resolve(SERVER_NAME), server);
		Files.write(local.resolve(PART_NAME), part);
		Path parent = cache.engineDir(TAG, BUILD).getParent();
		assertThrows(CancellationException.class, () ->
			files.engineFolder(BUILD, DownloadConsent.NEVER, QUIET, () -> {
				if (!Files.isDirectory(parent)) {
					return false;
				}
				try (var children = Files.list(parent)) {
					return children.anyMatch(path -> path.getFileName().toString().endsWith(".tmp"));
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
			}));
		try (var children = Files.list(parent)) {
			assertEquals(List.of(BUILD.id() + ".acquire.lock"),
				children.map(path -> path.getFileName().toString()).toList());
		}
	}

	@Test
	void configuredArchiveWithWrongChecksumIsRefused() throws Exception {
		Files.write(local.resolve(SERVER_NAME), new byte[server.length]);
		IOException error = assertThrows(IOException.class, () ->
			files.engineFolder(BUILD, DownloadConsent.ALLOW, QUIET, () -> false));
		assertTrue(error.getMessage().contains(SERVER_NAME));
		assertTrue(error.getMessage().contains("SHA-256"));
		assertEquals(0, requests.get());
	}

	@Test
	void timesOutWhenTheBodyStopsMakingProgress() throws Exception {
		CountDownLatch release = new CountDownLatch(1);
		mirror.createContext("/stall/", exchange -> {
			exchange.sendResponseHeaders(200, MODEL.length);
			try (var out = exchange.getResponseBody()) {
				out.write(MODEL[0]);
				out.flush();
				release.await();
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
		});
		Downloader downloader = new Downloader(HttpClient.newHttpClient(),
			"http://127.0.0.1:" + mirror.getAddress().getPort() + "/stall",
			cache.downloads(), Duration.ofMillis(500));
		try {
			IOException error = assertTimeoutPreemptively(Duration.ofSeconds(5), () ->
				assertThrows(IOException.class, () ->
					downloader.download(modelFile, cachedModel(), QUIET, () -> false)));
			assertTrue(error.getMessage().contains("body timed out"), error::getMessage);
			assertFalse(Files.exists(cachedModel()));
		}
		finally {
			release.countDown();
		}
	}

	@Test
	void partFoldersFollowTheManifestOrder() throws Exception {
		byte[] extra = zip(Map.of("extra/libextra.so", "extra"));
		ManifestFile extraFile = pin("extra.zip", Kind.SERVER_PART, extra, List.of());
		ManifestFile serverWithParts = pin(SERVER_NAME, Kind.SERVER, server,
			List.of(PART_NAME, extraFile.name()));
		EngineManifest manifest = new EngineManifest(2, "test-model", TAG, MODEL_NAME,
			List.of(extraFile, partFile, serverWithParts, modelFile));
		EngineSettings settings = new EngineSettings("https://unused.example", local,
			cache.root(), null, false, 15, 32768);
		EngineFiles ordered = new EngineFiles(settings, cache, manifest, HttpClient.newHttpClient());
		Files.write(local.resolve(SERVER_NAME), server);
		Files.write(local.resolve(PART_NAME), part);
		Files.write(local.resolve(extraFile.name()), extra);
		ordered.engineFolder(BUILD, DownloadConsent.NEVER, QUIET, () -> false);
		Path installed = cache.engineDir(TAG, BUILD);
		assertEquals(List.of(installed.resolve("runtime"), installed.resolve("extra")),
			ordered.partFolders(BUILD));
	}

	@Test
	void cachedArchiveMustStillMatchWhenSnapshotted() throws Exception {
		Files.createDirectories(cache.downloads());
		Path cached = Files.write(cache.downloads().resolve(SERVER_NAME), server);
		Files.write(cache.downloads().resolve(PART_NAME), part);
		Path installed = cache.engineDir(TAG, BUILD);
		AtomicBoolean changed = new AtomicBoolean();
		IOException error = assertThrows(IOException.class, () ->
			files.engineFolder(BUILD, DownloadConsent.NEVER, QUIET, () -> {
				try (var children = Files.list(installed.getParent())) {
					if (!changed.get() && children.anyMatch(path ->
						Files.exists(path.resolve(SERVER_NAME)))) {
						Files.write(cached, new byte[server.length]);
						changed.set(true);
					}
					return false;
				}
				catch (java.nio.file.NoSuchFileException e) {
					return false;
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
			}));
		assertTrue(changed.get());
		assertTrue(error.getMessage().contains(SERVER_NAME + " changed while being copied"),
			error::getMessage);
		assertFalse(Files.exists(installed));
		assertEquals(0, requests.get());
	}

	@Test
	void cancelledConfigureDownloadDiscardsPartialFile() throws Exception {
		AtomicBoolean cancelled = new AtomicBoolean();
		ProgressListener progress = new ProgressListener() {
			@Override
			public void progress(String name, long done, long total) {
				if (done > 0) {
					cancelled.set(true);
				}
			}

			@Override
			public boolean keepPartialDownloadOnCancel() {
				return false;
			}
		};
		assertThrows(CancellationException.class, () ->
			files.modelPath(QUANT, DownloadConsent.ALLOW, progress, cancelled::get));
		assertFalse(Files.exists(cachedModel()));
		try (var paths = Files.walk(cache.root())) {
			assertTrue(paths.noneMatch(path -> path.toString().endsWith(".part")));
		}
		assertEquals(1, requests.get());
	}

	@Test
	void cancelledDownloadLeavesNoUsableFile() throws Exception {
		AtomicBoolean cancelled = new AtomicBoolean();
		assertThrows(CancellationException.class, () -> files.modelPath(QUANT, DownloadConsent.ALLOW,
			(name, done, total) -> {
				if (done > 0) {
					cancelled.set(true);
				}
			}, cancelled::get));
		assertFalse(Files.exists(cachedModel()));
		assertEquals(1, requests.get());
	}

	@Test
	void halfExtractedBuildIsNeverUsed() throws Exception {
		Path installed = cache.engineDir(TAG, BUILD);
		Files.createDirectories(installed);
		Files.createFile(installed.resolveSibling(installed.getFileName() + ".acquire.lock"));
		Files.writeString(installed.resolve("llama-server"), "partial");
		Path stale = Files.createDirectory(installed.resolveSibling(installed.getFileName() + "." + UUID.randomUUID() + ".tmp"));
		Files.writeString(stale.resolve("llama-server"), "older");
		Path snapshots = Files.createDirectory(installed.resolveSibling(".archives-123"));
		Files.setLastModifiedTime(snapshots, FileTime.from(Instant.now().minusSeconds(90_000)));
		Path unrelated = Files.createDirectory(installed.resolveSibling(".archives-not-ours"));
		Path folder = files.engineFolder(BUILD, DownloadConsent.ALLOW, QUIET, () -> false);
		assertEquals("server", Files.readString(folder.resolve("llama-server")));
		assertTrue(Files.isRegularFile(installed.resolve("verified-from.properties")));
		assertFalse(Files.exists(stale));
		assertFalse(Files.exists(snapshots));
		assertTrue(Files.isDirectory(unrelated));
		assertEquals(folder, files.engineFolder(BUILD, DownloadConsent.NEVER, QUIET, () -> false));
		assertEquals(2, requests.get());
	}

	@Test
	void fileUrlIsBaseUrlPlusSlashPlusName() {
		String base = "https://h/api/v4/projects/ifce%2Febsim/packages/generic/p/v2";
		assertEquals(base + "/file.zip", Downloader.fileUrl(base, "file.zip"));
		assertEquals(base + "/file.zip", Downloader.fileUrl(base + "/", "file.zip"));
	}

	@Test
	void modelApprovalRunsWithoutTheAcquisitionLockAndRechecksTheCache() throws Exception {
		Path target = cachedModel();
		assertEquals(target, model((needed, bytes) -> {
			try {
				assertEquals(Boolean.TRUE, EngineFiles.tryLockedCreating(target, () -> {
					Files.write(target, MODEL);
					return true;
				}));
				return true;
			}
			catch (IOException e) {
				throw new AssertionError(e);
			}
		}));
		assertEquals(0, requests.get());
	}

	@Test
	void startupApprovesAllDownloadsTogetherAndReusesTheVerifiedModel() throws Exception {
		var config = new EngineConfig(TAG, BUILD, modelFile, 32768, 1);
		var approvals = new AtomicInteger();
		var approval = new EngineFiles.Approval((needed, bytes) -> {
			assertEquals(0, requests.get());
			assertEquals(List.of(serverFile, partFile, modelFile), needed);
			assertEquals(server.length + part.length + MODEL.length, bytes);
			try {
				Path version = cache.root().resolve("engine").resolve(TAG);
				Path model = cachedModel();
				assertEquals(Boolean.TRUE, EngineFiles.tryLockedCreating(version, () ->
					EngineFiles.tryLockedCreating(model, () -> {
						Files.write(model, MODEL);
						return true;
					})));
			}
			catch (IOException e) {
				throw new AssertionError(e);
			}
			approvals.incrementAndGet();
			return true;
		}, () -> false);
		var prepared = approval.run(() -> files.withStartArtifacts(QUANT, () -> false, () ->
			files.prepareForStart(config, approval, QUIET, () -> false)));
		assertEquals(1, approvals.get());
		assertEquals(2, requests.get());
		assertArrayEquals(MODEL, Files.readAllBytes(prepared.model().pathForLaunch()));
		assertEquals("server", Files.readString(prepared.folder().resolve("llama-server")));
	}

	@Test
	void localModelIsHashedOnceAroundAnArchiveDownloadApproval() throws Exception {
		Path localModel = Files.write(local.resolve(MODEL_NAME), MODEL);
		boolean hasFileKey = Files.readAttributes(localModel, BasicFileAttributes.class).fileKey() != null;
		var config = new EngineConfig(TAG, BUILD, modelFile, 32768, 1);
		var modelHashes = new AtomicInteger();
		BooleanSupplier cancelled = () -> {
			if (requests.get() == 0 && StackWalker.getInstance().walk(frames -> frames.anyMatch(frame ->
					frame.getClassName().equals(Downloader.class.getName()) &&
						frame.getMethodName().equals("verifiedAttributes")))) {
				modelHashes.incrementAndGet();
			}
			return false;
		};
		var approval = new EngineFiles.Approval((needed, bytes) -> {
			assertEquals(List.of(serverFile, partFile), needed);
			return true;
		}, cancelled);
		var prepared = approval.run(() -> files.withStartArtifacts(QUANT, cancelled,
			() -> files.prepareForStart(config, approval, QUIET, cancelled)));
		assertEquals(local.resolve(MODEL_NAME), prepared.model().pathForLaunch());
		assertEquals(hasFileKey ? 1 : 2, modelHashes.get());
	}

	@Test
	void preparedArtifactsAreNotCurrentIfTheModelCannotBeRead() throws Exception {
		Path localModel = Files.write(local.resolve(MODEL_NAME), MODEL);
		var config = new EngineConfig(TAG, BUILD, modelFile, 32768, 1);
		var approval = new EngineFiles.Approval(DownloadConsent.ALLOW, () -> false);
		var prepared = approval.run(() -> files.withStartArtifacts(QUANT, () -> false,
			() -> files.prepareForStart(config, approval, QUIET, () -> false)));
		assertTrue(files.isCurrent(config, prepared));
		Files.delete(localModel);
		try {
			Files.createSymbolicLink(localModel, localModel.getFileName());
		}
		catch (UnsupportedOperationException | IOException e) {
			assumeTrue(false, "Symbolic links are unavailable");
		}
		var logged = new AtomicReference<Throwable>();
		try (var capture = captureLogs(Level.FINE, record -> logged.set(record.getThrown()))) {
			assertFalse(files.isCurrent(config, prepared));
			assertInstanceOf(IOException.class, logged.get());
		}
	}

	@Test
	void matchingModelSizeAndTimeWithoutAFileKeyRequireReverification() throws Exception {
		try (var zip = FileSystems.newFileSystem(tmp.resolve("local.zip"), Map.of("create", "true"))) {
			Path folder = zip.getPath("/");
			Path localModel = Files.write(folder.resolve(MODEL_NAME), MODEL);
			var before = Files.readAttributes(localModel, BasicFileAttributes.class);
			assertNull(before.fileKey());
			var source = new EngineSettings(settings.baseUrl(), folder, null, QUANT, false, 1, 32768);
			var zipFiles = new EngineFiles(source, cache, manifest, HttpClient.newHttpClient());
			var config = new EngineConfig(TAG, BUILD, modelFile, 32768, 1);
			var approval = new EngineFiles.Approval((needed, bytes) -> {
				try {
					Files.write(localModel, new byte[MODEL.length]);
					Files.setLastModifiedTime(localModel, before.lastModifiedTime());
					var after = Files.readAttributes(localModel, BasicFileAttributes.class);
					assertTrue(Downloader.sameFile(before, after));
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
				return true;
			}, () -> false);
			var error = assertThrows(IOException.class, () -> approval.run(() ->
				zipFiles.withStartArtifacts(QUANT, () -> false,
					() -> zipFiles.prepareForStart(config, approval, QUIET, () -> false))));
			assertTrue(error.getMessage().contains("configured folder file has the wrong size or SHA-256"));
			assertEquals(0, requests.get());
		}
	}

	@Test
	void configuredModelChangedDuringApprovalIsVerifiedAgain() throws Exception {
		Path localModel = Files.write(local.resolve(MODEL_NAME), MODEL);
		var config = new EngineConfig(TAG, BUILD, modelFile, 32768, 1);
		var approval = new EngineFiles.Approval((needed, bytes) -> {
			try {
				Files.write(localModel, new byte[MODEL.length]);
				Files.setLastModifiedTime(localModel, FileTime.fromMillis(1));
			}
			catch (IOException e) {
				throw new AssertionError(e);
			}
			return true;
		}, () -> false);
		var error = assertThrows(IOException.class, () -> approval.run(() ->
			files.withStartArtifacts(QUANT, () -> false,
				() -> files.prepareForStart(config, approval, QUIET, () -> false))));
		assertTrue(error.getMessage().contains("configured folder file has the wrong size or SHA-256"));
		assertEquals(0, requests.get());
	}

	@Test
	void anArtifactThatBecomesMissingNeedsItsOwnApproval() throws Exception {
		Path localModel = Files.write(local.resolve(MODEL_NAME), MODEL);
		var config = new EngineConfig(TAG, BUILD, modelFile, 32768, 1);
		var prompts = new ArrayList<List<ManifestFile>>();
		var approval = new EngineFiles.Approval((needed, bytes) -> {
			prompts.add(needed);
			assertEquals(0, requests.get());
			if (prompts.size() == 1) {
				try {
					Files.delete(localModel);
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
			}
			return prompts.size() == 1;
		}, () -> false);
		var error = assertThrows(IOException.class, () -> approval.run(() -> files.withStartArtifacts(QUANT,
			() -> false, () -> files.prepareForStart(config, approval, QUIET, () -> false))));
		assertTrue(error.getMessage().startsWith("Could not prepare " + SERVER_NAME + ": "),
			error::getMessage);
		assertEquals(List.of(List.of(serverFile, partFile), List.of(modelFile)), prompts);
		assertEquals(0, requests.get());
	}

	@Test
	void downloadedArchivesAreHashedOnceAndTheVerifiedBytesAreUnpacked() throws Exception {
		var checksums = new AtomicInteger();
		Path installed = files.engineFolder(BUILD, DownloadConsent.ALLOW, QUIET, () -> {
			if (StackWalker.getInstance().walk(frames -> frames.anyMatch(frame ->
					frame.getClassName().equals(Downloader.class.getName()) &&
						frame.getMethodName().equals("verifiedAttributes")))) {
				checksums.incrementAndGet();
			}
			return false;
		});
		assertEquals("server", Files.readString(installed.resolve("llama-server")));
		assertEquals(2, requests.get());
		assertEquals(2, checksums.get());
	}

	@Test
	void aCompletedArchiveIsKeptIfAnotherArchiveIsCancelled() throws Exception {
		var cancelled = new AtomicBoolean();
		assertThrows(CancellationException.class, () -> files.engineFolder(BUILD,
			DownloadConsent.ALLOW, (name, done, total) -> {
				if (name.equals(PART_NAME) && done > 0) {
					cancelled.set(true);
				}
			}, cancelled::get));
		assertArrayEquals(server, Files.readAllBytes(cache.downloads().resolve(SERVER_NAME)));
		assertTrue(Files.notExists(cache.engineDir(TAG, BUILD)));
	}

	@Test
	void strictFolderNeedsEveryPinnedPartEvenWithWarmInstall() throws Exception {
		Files.write(local.resolve(SERVER_NAME), server);
		Path localPart = Files.write(local.resolve(PART_NAME), part);
		Files.write(local.resolve(MODEL_NAME), MODEL);
		files.engineFolder(BUILD, DownloadConsent.NEVER, QUIET, () -> false);
		Files.delete(localPart);
		IOException error = assertThrows(IOException.class,
			() -> prepareServe(true, null, null, DownloadConsent.ALLOW));
		assertTrue(error.getMessage().contains(PART_NAME));
		assertEquals(0, requests.get());
	}

	@Test
	void strictFolderNeedsPinnedModelEvenWithWarmCache() throws Exception {
		Files.write(local.resolve(SERVER_NAME), server);
		Files.write(local.resolve(PART_NAME), part);
		Files.write(cachedModel(), MODEL);
		IOException error = assertThrows(IOException.class,
			() -> prepareServe(true, null, null, (needed, bytes) -> fail("Unexpected approval")));
		assertTrue(error.getMessage().contains(MODEL_NAME));
		assertEquals(0, requests.get());
	}

	@Test
	void rejectsCorruptConfiguredArchiveDespiteWarmInstall() throws Exception {
		Path localServer = Files.write(local.resolve(SERVER_NAME), server);
		Files.write(local.resolve(PART_NAME), part);
		Files.write(local.resolve(MODEL_NAME), MODEL);
		var prepared = prepareServe(true, null, null, DownloadConsent.NEVER);
		assertEquals(local.resolve(MODEL_NAME), prepared.model());
		assertEquals("server", Files.readString(prepared.server()));
		Files.write(localServer, new byte[server.length]);
		IOException error = assertThrows(IOException.class,
			() -> prepareServe(true, null, null, DownloadConsent.NEVER));
		assertTrue(error.getMessage().contains(SERVER_NAME));
		assertEquals(0, requests.get());
	}

	@Test
	void groupsMissingPinnedInputsWhenUsingACustomModel() throws Exception {
		assertThrows(IOException.class, () -> prepareServe(false, null, null, DownloadConsent.NEVER));
		assertEquals(0, requests.get());
		Path customModel = Files.writeString(tmp.resolve("custom.gguf"), "custom model");
		Path version = cache.root().resolve("engine").resolve(TAG);
		Path model = cache.modelFile("test-model", MODEL_NAME);
		var prepared = files.withServeArtifacts(BUILD, QUANT, null, customModel, false,
			(needed, bytes) -> {
				assertEquals(List.of(serverFile, partFile), needed);
				assertEquals(serverFile.size() + partFile.size(), bytes);
				try {
					assertEquals(Boolean.TRUE, EngineFiles.tryLockedCreating(version, () -> true));
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
				return true;
			}, QUIET, () -> false, artifacts -> {
				assertNull(EngineFiles.tryLockedCreating(version, () -> true));
				assertNull(EngineFiles.tryLockedCreating(cache.engineDir(TAG, BUILD), () -> true));
				return artifacts;
			});
		assertEquals(customModel, prepared.model());
		assertEquals(List.of(cache.engineDir(TAG, BUILD).resolve("runtime")), prepared.partFolders());
		assertEquals(2, requests.get());
		assertEquals(prepared, prepareServe(false, null, customModel, DownloadConsent.NEVER));
		assertEquals(2, requests.get());
		assertTrue(Files.notExists(model));
	}

	@Test
	void customServerSkipsOnlyItsArchiveAndParts() throws Exception {
		Path customServer = executableOverride();
		var prepared = files.withServeArtifacts(overrideBuild(), QUANT, customServer, null, false,
			(needed, bytes) -> {
				assertEquals(List.of(modelFile), needed);
				assertEquals(modelFile.size(), bytes);
				return true;
			}, QUIET, () -> false, artifacts -> {
				assertNull(EngineFiles.tryLockedCreating(cachedModel(), () -> true));
				return artifacts;
			});
		assertEquals(customServer, prepared.server());
		assertEquals(cachedModel(), prepared.model());
		assertEquals(List.of(), prepared.partFolders());
		assertTrue(Files.notExists(cache.root().resolve("engine")));
		assertEquals(1, requests.get());
	}

	@Test
	void rejectsCustomServerRemovedDuringDownloadApproval() throws Exception {
		Path customServer = executableOverride();
		IOException error = assertThrows(IOException.class, () -> files.withServeArtifacts(
			overrideBuild(), QUANT, customServer, null, false, (needed, bytes) -> {
				assertEquals(List.of(modelFile), needed);
				assertDoesNotThrow(() -> Files.delete(customServer));
				return true;
			}, QUIET, () -> false, artifacts -> fail("Unexpected use of a removed server")));
		assertTrue(error.getMessage().contains("--llama-server"));
	}

	@Test
	void rejectsCustomModelReplacedByDirectoryDuringDownloadApproval() throws Exception {
		Path customModel = Files.writeString(tmp.resolve("custom.gguf"), "custom model");
		IOException error = assertThrows(IOException.class, () -> files.withServeArtifacts(
			BUILD, QUANT, null, customModel, false, (needed, bytes) -> {
				assertEquals(List.of(serverFile, partFile), needed);
				assertDoesNotThrow(() -> {
					Files.delete(customModel);
					Files.createDirectory(customModel);
				});
				return true;
			}, QUIET, () -> false, artifacts -> fail("Unexpected use of a model directory")));
		assertTrue(error.getMessage().contains("--model"));
	}

	@Test
	void bothCustomInputsAvoidCacheAndApproval() throws Exception {
		Path customServer = executableOverride();
		Path customModel = Files.writeString(tmp.resolve("custom.gguf"), "custom model");
		var prepared = files.withServeArtifacts(overrideBuild(), QUANT, customServer, customModel,
			true, (needed, bytes) -> fail("Unexpected approval"), QUIET, () -> false, value -> value);
		assertEquals(customServer, prepared.server());
		assertEquals(customModel, prepared.model());
		assertEquals(List.of(), prepared.partFolders());
		assertTrue(Files.notExists(cache.root()));
		assertEquals(0, requests.get());
	}

	@Test
	void invalidOverridesFailBeforeAcquiringPinnedInputs() throws Exception {
		Path invalidServer = Files.writeString(tmp.resolve("not-executable"), "custom server");
		assertThrows(IOException.class, () -> files.withServeArtifacts(overrideBuild(), QUANT,
			invalidServer, null, false, DownloadConsent.ALLOW, QUIET, () -> false,
			artifacts -> fail("Unexpected use")));
		assertThrows(IOException.class, () -> prepareServe(false, null, local, DownloadConsent.ALLOW));
		assertTrue(Files.notExists(cache.root()));
		assertEquals(0, requests.get());
	}

	private EngineFiles.ServeArtifacts prepareServe(boolean folderOnly, Path serverOverride,
			Path modelOverride, DownloadConsent consent) throws IOException {
		return files.withServeArtifacts(BUILD, QUANT, serverOverride, modelOverride, folderOnly,
			consent, QUIET, () -> false, artifacts -> artifacts);
	}

	private static EngineBuild overrideBuild() {
		return Platform.current().os().equals("windows") ?
			new EngineBuild("windows", "x64", "custom", EngineBuild.Accelerator.CPU) : BUILD;
	}

	private Path executableOverride() throws IOException {
		boolean windows = overrideBuild().os().equals("windows");
		Path executable = Files.writeString(tmp.resolve(windows ? "custom.exe" : "custom-server"),
			"custom server");
		if (!windows) {
			assertTrue(executable.toFile().setExecutable(true, true));
		}
		return executable;
	}

	@Test
	void serverAndPartsUnpackIntoOneFolder() throws Exception {
		Files.write(local.resolve(SERVER_NAME), server);
		Files.createDirectories(cache.downloads());
		Files.write(cache.downloads().resolve(PART_NAME), part);
		Path folder = files.engineFolder(BUILD, DownloadConsent.NEVER, QUIET, () -> false);
		Path installed = cache.engineDir(TAG, BUILD);
		assertEquals(installed.resolve("engine"), folder);
		assertEquals("server", Files.readString(folder.resolve("llama-server")));
		assertEquals("runtime", Files.readString(installed.resolve("runtime/libcuda.so")));
		assertEquals(List.of(installed.resolve("runtime")), files.partFolders(BUILD));
		assertFalse(Files.exists(cache.downloads().resolve(PART_NAME)));
		assertTrue(Files.exists(local.resolve(SERVER_NAME)));
	}

	private Path cachedModel() throws IOException {
		Path path = cache.modelFile("test-model", MODEL_NAME);
		Files.createDirectories(path.getParent());
		return path;
	}

	private Path model(DownloadConsent consent) throws IOException {
		return files.modelPath(QUANT, consent, QUIET, () -> false);
	}

	private void stalePart() throws IOException {
		Files.createDirectories(cache.downloads());
		Path partial = Files.write(cache.downloads().resolve(MODEL_NAME + ".1.part"),
			java.util.Arrays.copyOf(MODEL, 5));
		Files.setLastModifiedTime(partial, FileTime.from(Instant.now().minusSeconds(180)));
	}

	static byte[] zip(Map<String, String> entries) throws IOException {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (var out = new ZipOutputStream(bytes)) {
			for (var entry : entries.entrySet()) {
				out.putNextEntry(new ZipEntry(entry.getKey()));
				out.write(entry.getValue().getBytes(UTF_8));
				out.closeEntry();
			}
		}
		return bytes.toByteArray();
	}

	private ManifestFile pin(String name, Kind kind, byte[] bytes, List<String> parts)
			throws Exception {
		String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
		boolean model = kind == Kind.MODEL;
		return new ManifestFile(name, kind, model ? "gguf" : "zip", model ? QUANT : null,
			bytes.length, hash, model ? null : BUILD.os(), model ? null : BUILD.arch(),
			model ? null : BUILD.variant(), parts);
	}
}
