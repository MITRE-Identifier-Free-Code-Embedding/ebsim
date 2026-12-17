package ghidra.features.bsim.embedding.source;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.*;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipException;

import com.google.gson.*;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class GithubRepositoryFetcher implements RepoFetcher {

	private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(90);
	private static final int DOWNLOAD_ATTEMPTS = 2;
	private static final int CURL_DOWNLOAD_RETRIES = 2;
	private static final Duration RETRY_DELAY = Duration.ofSeconds(2);
	private static final String CACHE_MANIFEST = ".bsimembedding-github-cache.properties";
	private static final String CACHE_VERSION = "1";
	private static final long RAW_FALLBACK_MAX_FILE_BYTES = 2L * 1024L * 1024L;
	private static final List<String> RAW_FALLBACK_EXTENSIONS =
		List.of(".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".ipp", ".inl");
	private static final List<String> RAW_FALLBACK_IGNORED_DIRECTORIES =
		List.of(".git", ".hg", ".svn", "build", "out", "target", "bin", "obj", "node_modules",
			"vendor", "third_party", "external", "deps", ".gradle", ".idea", ".vs");

	private final HttpClient client;
	private final List<ArchiveDownloadStrategy> archiveDownloadStrategies;
	private final SourceTreeFallbackStrategy sourceTreeFallbackStrategy;

	public GithubRepositoryFetcher() {
		this.client = createClient();
		this.archiveDownloadStrategies = defaultArchiveDownloadStrategies();
		this.sourceTreeFallbackStrategy = new RawSourceTreeFallbackStrategy();
	}

	public GithubRepositoryFetcher(List<ArchiveDownloadStrategy> archiveDownloadStrategies) {
		this.client = createClient();
		if (archiveDownloadStrategies.isEmpty()) {
			throw new IllegalArgumentException("At least one GitHub archive download strategy is required");
		}
		this.archiveDownloadStrategies = List.copyOf(archiveDownloadStrategies);
		this.sourceTreeFallbackStrategy = new RawSourceTreeFallbackStrategy();
	}

	public GithubRepositoryFetcher(List<ArchiveDownloadStrategy> archiveDownloadStrategies,
			SourceTreeFallbackStrategy sourceTreeFallbackStrategy) {
		this.client = createClient();
		if (archiveDownloadStrategies.isEmpty()) {
			throw new IllegalArgumentException("At least one GitHub archive download strategy is required");
		}
		this.archiveDownloadStrategies = List.copyOf(archiveDownloadStrategies);
		this.sourceTreeFallbackStrategy = sourceTreeFallbackStrategy;
	}

	@Override
	public ResolvedSourceRepo fetch(String githubUrl, Path cacheDirectory, TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException {
		GithubRepoSpec spec = GithubRepoSpec.parse(githubUrl);
		monitor.setMessage("Resolving " + spec.owner() + "/" + spec.repo());
		String ref = spec.ref();
		if (ref.isBlank()) {
			ref = defaultBranch(spec, monitor);
		}

		Path target = cacheDirectory.resolve("github-" + spec.owner() + "-" + spec.repo() + "-" +
			HashUtilities.md5Hex(ref)).toAbsolutePath();
		Path cachedRoot = validateCache(target, spec, ref, monitor);
		if (cachedRoot != null) {
			monitor.setMessage("Using cached " + spec.owner() + "/" + spec.repo() + "@" + ref);
			return resolvedRepo(spec, ref, cachedRoot);
		}

		monitor.checkCancelled();
		acquireSourceTree(spec, ref, target, monitor);
		Path root = singleChildDirectory(target);
		writeCacheManifest(target, root, spec, ref, monitor);
		return resolvedRepo(spec, ref, root);
	}

	private static ResolvedSourceRepo resolvedRepo(GithubRepoSpec spec, String ref, Path root) {
		return new ResolvedSourceRepo(root, "https://github.com/" + spec.owner() + "/" + spec.repo(),
			spec.owner() + "/" + spec.repo(), ref, "");
	}

	private String defaultBranch(GithubRepoSpec spec, TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException {
		URI uri = URI.create("https://api.github.com/repos/" + spec.owner() + "/" + spec.repo());
		HttpResponse<String> response =
			sendCancellable(githubJsonRequest(uri).GET().build(), HttpResponse.BodyHandlers.ofString(),
				monitor);
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			throw new IOException("GitHub returned HTTP " + response.statusCode() + " for " + uri);
		}
		JsonObject object = JsonParser.parseString(response.body()).getAsJsonObject();
		JsonElement branch = object.get("default_branch");
		if (branch == null || branch.getAsString().isBlank()) {
			throw new IOException("GitHub response did not include default_branch for " +
				spec.owner() + "/" + spec.repo());
		}
		return branch.getAsString();
	}

	private List<ArchiveDownloadStrategy> defaultArchiveDownloadStrategies() {
		return List.of(
			new ArchiveDownloadStrategy() {
				@Override
				public String name() {
					return "GitHub API archive";
				}

				@Override
				public void download(String owner, String repo, String ref, Path archive,
						int attempt, TaskMonitor monitor)
						throws IOException, InterruptedException, CancelledException {
					GithubRepoSpec spec = new GithubRepoSpec(owner, repo, ref);
					downloadArchiveWithJava(spec, ref, apiZipUri(spec, ref), archive, attempt, monitor);
				}
			},
			new ArchiveDownloadStrategy() {
				@Override
				public String name() {
					return "GitHub codeload curl archive";
				}

				@Override
				public void download(String owner, String repo, String ref, Path archive,
						int attempt, TaskMonitor monitor)
						throws IOException, InterruptedException, CancelledException {
					GithubRepoSpec spec = new GithubRepoSpec(owner, repo, ref);
					downloadArchiveWithCurl(spec, ref, codeloadZipUri(spec, ref), archive, monitor);
				}
			});
	}

	private void acquireSourceTree(GithubRepoSpec spec, String ref, Path target,
			TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException {
		IOException last = null;
		List<String> triedStrategies = new ArrayList<>();
		for (ArchiveDownloadStrategy strategy : archiveDownloadStrategies) {
			triedStrategies.add(strategy.name());
			for (int attempt = 1; attempt <= DOWNLOAD_ATTEMPTS; attempt++) {
				monitor.checkCancelled();
				deleteDirectory(target, monitor);
				Files.createDirectories(target);
				Path archive = target.resolve(".github-archive.zip");
				try {
					strategy.download(spec.owner(), spec.repo(), ref, archive, attempt, monitor);
					extractArchive(spec, ref, archive, target, monitor);
					return;
				}
				catch (IOException e) {
					last = e;
					Files.deleteIfExists(archive);
					if (e instanceof ArchiveValidationException) {
						monitor.setMessage("GitHub archive was incomplete with " +
							strategy.name() + "; trying another method");
						break;
					}
					if (attempt >= DOWNLOAD_ATTEMPTS || !isRetryableDownloadFailure(e)) {
						break;
					}
					monitor.setMessage("GitHub archive failed with " + strategy.name() +
						"; retrying " + (attempt + 1) + " of " + DOWNLOAD_ATTEMPTS);
					sleepBeforeRetry(monitor);
				}
				finally {
					monitor.setIndeterminate(false);
				}
			}
			if (last != null && !isRetryableDownloadFailure(last)) {
				break;
			}
		}

		if (sourceTreeFallbackStrategy != null &&
			(last == null || isRetryableDownloadFailure(last))) {
			try {
				triedStrategies.add(sourceTreeFallbackStrategy.name());
				fetchSourceTreeWithFallback(spec, ref, target, monitor);
				return;
			}
			catch (IOException e) {
				if (last != null) {
					e.addSuppressed(last);
				}
				last = e;
			}
		}

		throw new IOException("GitHub archive download failed for " + spec.owner() + "/" +
			spec.repo() + "@" + ref + " using " + String.join(", ", triedStrategies), last);
	}

	private void fetchSourceTreeWithFallback(GithubRepoSpec spec, String ref, Path target,
			TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException {
		monitor.checkCancelled();
		deleteDirectory(target, monitor);
		Files.createDirectories(target);
		Path root = target.resolve("git-tree");
		sourceTreeFallbackStrategy.fetch(spec.owner(), spec.repo(), ref, root, monitor);
		deleteDirectory(root.resolve(".git"), monitor);
	}

	private static void extractArchive(GithubRepoSpec spec, String ref, Path archive, Path target,
			TaskMonitor monitor) throws IOException, CancelledException {
		monitor.setMessage("Validating " + spec.owner() + "/" + spec.repo() + "@" + ref);
		try {
			validateZipArchive(archive, monitor);
		}
		catch (IOException e) {
			throw new ArchiveValidationException("GitHub archive failed ZIP validation", e);
		}
		monitor.setMessage("Extracting " + spec.owner() + "/" + spec.repo() + "@" + ref);
		try (InputStream stream = Files.newInputStream(archive)) {
			unzip(stream, target, monitor);
		}
		Files.deleteIfExists(archive);
	}

	private static void validateZipArchive(Path archive, TaskMonitor monitor)
			throws IOException, CancelledException {
		int fileCount = 0;
		byte[] buffer = new byte[64 * 1024];
		try (ZipFile zip = new ZipFile(archive.toFile())) {
			var entries = zip.entries();
			while (entries.hasMoreElements()) {
				monitor.checkCancelled();
				ZipEntry entry = entries.nextElement();
				if (entry.isDirectory()) {
					continue;
				}
				fileCount++;
				try (InputStream input = zip.getInputStream(entry)) {
					while (input.read(buffer) >= 0) {
						monitor.checkCancelled();
					}
				}
			}
		}
		if (fileCount == 0) {
			throw new IOException("GitHub archive did not contain files");
		}
	}

	private void downloadArchiveWithJava(GithubRepoSpec spec, String ref, URI zipUri, Path archive,
			int attempt, TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException {
		String message = "Downloading " + spec.owner() + "/" + spec.repo() + "@" + ref;
		if (DOWNLOAD_ATTEMPTS > 1) {
			message += " (" + attempt + "/" + DOWNLOAD_ATTEMPTS + ")";
		}
		monitor.setMessage(message);
		HttpRequest request = githubRequest(zipUri).GET().build();
		HttpResponse<InputStream> response =
			sendCancellable(request, HttpResponse.BodyHandlers.ofInputStream(), monitor);
		try (InputStream body = response.body()) {
			if (response.statusCode() < 200 || response.statusCode() >= 300) {
				throw new GitHubHttpException(response.statusCode(), zipUri);
			}
			ProgressInputStream progressStream =
				new ProgressInputStream(body, responseContentLength(response), monitor);
			copyInputToFile(progressStream, archive, monitor);
		}
	}

	private static void downloadArchiveWithCurl(GithubRepoSpec spec, String ref, URI zipUri,
			Path archive, TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException {
		monitor.setMessage("Downloading " + spec.owner() + "/" + spec.repo() + "@" + ref +
			" with curl fallback");
		monitor.initialize(0);
		monitor.setIndeterminate(true);
		List<String> command = List.of("curl",
			"--location",
			"--fail",
			"--silent",
			"--show-error",
			"--retry", Integer.toString(CURL_DOWNLOAD_RETRIES),
			"--retry-delay", Long.toString(RETRY_DELAY.toSeconds()),
			"--retry-all-errors",
			"--connect-timeout", "20",
			"--output", archive.toString(),
			zipUri.toString());
		CurlResult result = runCurl(command, monitor);
		if (result.exitCode() == 0) {
			return;
		}
		if (result.stderr().contains("retry-all-errors")) {
			command = List.of("curl",
				"--location",
				"--fail",
				"--silent",
				"--show-error",
				"--retry", Integer.toString(CURL_DOWNLOAD_RETRIES),
				"--retry-delay", Long.toString(RETRY_DELAY.toSeconds()),
				"--connect-timeout", "20",
				"--output", archive.toString(),
				zipUri.toString());
			result = runCurl(command, monitor);
			if (result.exitCode() == 0) {
				return;
			}
		}
		throw new IOException("curl failed downloading GitHub archive from " + zipUri +
			" with exit code " + result.exitCode() + ": " + result.stderr());
	}

	private static CurlResult runCurl(List<String> command, TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException {
		Path errorLog = Files.createTempFile("bsim-github-curl-", ".err");
		Process process;
		try {
			process = new ProcessBuilder(command)
					.redirectOutput(ProcessBuilder.Redirect.DISCARD)
					.redirectError(errorLog.toFile())
					.start();
		}
		catch (IOException e) {
			Files.deleteIfExists(errorLog);
			throw new IOException("curl is not available for GitHub archive fallback", e);
		}
		try {
			while (process.isAlive()) {
				try {
					monitor.checkCancelled();
				}
				catch (CancelledException e) {
					process.destroyForcibly();
					throw e;
				}
				process.waitFor(250, TimeUnit.MILLISECONDS);
			}
			String stderr = Files.isRegularFile(errorLog) ?
				Files.readString(errorLog, StandardCharsets.UTF_8).trim() : "";
			return new CurlResult(process.exitValue(), stderr);
		}
		finally {
			Files.deleteIfExists(errorLog);
		}
	}

	private static void sleepBeforeRetry(TaskMonitor monitor)
			throws CancelledException, InterruptedException {
		long remaining = RETRY_DELAY.toMillis();
		while (remaining > 0) {
			monitor.checkCancelled();
			long step = Math.min(250, remaining);
			Thread.sleep(step);
			remaining -= step;
		}
	}

	private <T> HttpResponse<T> sendCancellable(HttpRequest request,
			HttpResponse.BodyHandler<T> bodyHandler, TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException {
		CompletableFuture<HttpResponse<T>> future = client.sendAsync(request, bodyHandler);
		while (true) {
			try {
				monitor.checkCancelled();
				return future.get(250, TimeUnit.MILLISECONDS);
			}
			catch (TimeoutException e) {
				continue;
			}
			catch (CancellationException e) {
				throw new CancelledException("HTTP request was cancelled");
			}
			catch (ExecutionException e) {
				Throwable cause = e.getCause();
				if (cause instanceof IOException ioException) {
					throw ioException;
				}
				if (cause instanceof InterruptedException interruptedException) {
					throw interruptedException;
				}
				throw new IOException("GitHub HTTP request failed", cause);
			}
			catch (CancelledException e) {
				future.cancel(true);
				throw e;
			}
		}
	}

	private static HttpRequest.Builder githubRequest(URI uri) {
		return HttpRequest.newBuilder(uri)
				.version(HttpClient.Version.HTTP_1_1)
				.timeout(REQUEST_TIMEOUT)
				.header("Accept", "application/octet-stream, application/zip, */*")
				.header("User-Agent", "Ghidra-BSimEmbedding");
	}

	private static HttpRequest.Builder githubJsonRequest(URI uri) {
		return HttpRequest.newBuilder(uri)
				.version(HttpClient.Version.HTTP_1_1)
				.timeout(REQUEST_TIMEOUT)
				.header("Accept", "application/vnd.github+json")
				.header("User-Agent", "Ghidra-BSimEmbedding");
	}

	private static URI apiZipUri(GithubRepoSpec spec, String ref) {
		return URI.create("https://api.github.com/repos/" + spec.owner() + "/" +
			spec.repo() + "/zipball/" + ref);
	}

	private static URI codeloadZipUri(GithubRepoSpec spec, String ref) {
		return URI.create("https://codeload.github.com/" + spec.owner() + "/" + spec.repo() +
			"/zip/" + ref);
	}

	private static URI treeUri(String owner, String repo, String ref) {
		return URI.create("https://api.github.com/repos/" + owner + "/" + repo +
			"/git/trees/" + encodePathComponent(ref) + "?recursive=1");
	}

	private static URI rawFileUri(String owner, String repo, String ref, String path) {
		return URI.create("https://raw.githubusercontent.com/" + owner + "/" + repo + "/" +
			encodePathComponent(ref) + "/" + encodePath(path));
	}

	private static String encodePath(String path) {
		String[] parts = path.split("/", -1);
		StringBuilder builder = new StringBuilder();
		for (int i = 0; i < parts.length; i++) {
			if (i > 0) {
				builder.append('/');
			}
			builder.append(encodePathComponent(parts[i]));
		}
		return builder.toString();
	}

	private static String encodePathComponent(String text) {
		return URLEncoder.encode(text, StandardCharsets.UTF_8).replace("+", "%20");
	}

	private static long responseContentLength(HttpResponse<?> response) {
		return response.headers()
				.firstValueAsLong("Content-Length")
				.orElse(-1);
	}

	private static void unzip(InputStream stream, Path target, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (ZipInputStream zip = new ZipInputStream(stream)) {
			ZipEntry entry;
			while ((entry = zip.getNextEntry()) != null) {
				monitor.checkCancelled();
				Path output = target.resolve(entry.getName()).normalize();
				if (!output.startsWith(target)) {
					throw new IOException("Unsafe zip entry: " + entry.getName());
				}
				if (entry.isDirectory()) {
					Files.createDirectories(output);
				}
				else {
					Files.createDirectories(output.getParent());
					copyZipEntry(zip, output, monitor);
				}
				zip.closeEntry();
			}
		}
	}

	private static void copyZipEntry(InputStream input, Path output, TaskMonitor monitor)
			throws IOException, CancelledException {
		copyInputToFile(input, output, monitor);
	}

	private static void copyInputToFile(InputStream input, Path output, TaskMonitor monitor)
			throws IOException, CancelledException {
		Path tmp = output.resolveSibling(output.getFileName() + ".tmp");
		byte[] buffer = new byte[64 * 1024];
		try (OutputStream out = Files.newOutputStream(tmp)) {
			int read;
			while ((read = input.read(buffer)) >= 0) {
				monitor.checkCancelled();
				out.write(buffer, 0, read);
			}
		}
		try {
			Files.move(tmp, output, StandardCopyOption.REPLACE_EXISTING,
				StandardCopyOption.ATOMIC_MOVE);
		}
		catch (AtomicMoveNotSupportedException e) {
			Files.move(tmp, output, StandardCopyOption.REPLACE_EXISTING);
		}
	}

	private static boolean isRetryableDownloadFailure(Throwable throwable) {
		for (Throwable current = throwable; current != null; current = current.getCause()) {
			if (current instanceof ArchiveValidationException) {
				return true;
			}
			if (current instanceof GitHubHttpException httpException) {
				int status = httpException.statusCode();
				return status == 429 || status >= 500;
			}
			if (current instanceof EOFException ||
				current instanceof InterruptedIOException ||
				current instanceof java.net.SocketException ||
				current instanceof java.net.http.HttpTimeoutException ||
				current instanceof ZipException) {
				return true;
			}
			String message = current.getMessage();
			if (message != null) {
				String lower = message.toLowerCase();
				if (lower.contains("connection reset") ||
					lower.contains("chunked transfer") ||
					lower.equals("closed") ||
					lower.contains("stream closed") ||
					lower.contains("closed while") ||
					lower.contains("unexpected end")) {
					return true;
				}
			}
		}
		return false;
	}

	private static final class ProgressInputStream extends FilterInputStream {
		private final TaskMonitor monitor;

		private ProgressInputStream(InputStream delegate, long contentLength, TaskMonitor monitor) {
			super(delegate);
			this.monitor = monitor;
			if (contentLength > 0) {
				monitor.setIndeterminate(false);
				monitor.initialize(contentLength);
				monitor.setShowProgressValue(true);
			}
			else {
				monitor.initialize(0);
				monitor.setIndeterminate(true);
			}
		}

		@Override
		public int read() throws IOException {
			int value = super.read();
			if (value >= 0) {
				monitor.incrementProgress(1);
			}
			return value;
		}

		@Override
		public int read(byte[] b, int off, int len) throws IOException {
			int read = super.read(b, off, len);
			if (read > 0) {
				monitor.incrementProgress(read);
			}
			return read;
		}
	}

	private static Path singleChildDirectory(Path target) throws IOException {
		try (var stream = Files.list(target)) {
			return stream.filter(Files::isDirectory).findFirst().orElse(target);
		}
	}

	private static Path validateCache(Path target, GithubRepoSpec spec, String ref,
			TaskMonitor monitor) throws IOException, CancelledException {
		Path manifest = target.resolve(CACHE_MANIFEST);
		if (!Files.isRegularFile(manifest)) {
			return null;
		}
		Properties properties = new Properties();
		try (Reader reader = Files.newBufferedReader(manifest, StandardCharsets.UTF_8)) {
			properties.load(reader);
		}
		if (!CACHE_VERSION.equals(properties.getProperty("version")) ||
			!spec.owner().equals(properties.getProperty("owner")) ||
			!spec.repo().equals(properties.getProperty("repo")) ||
			!ref.equals(properties.getProperty("ref"))) {
			return null;
		}
		Path root = target.resolve(properties.getProperty("root", "")).normalize();
		if (!root.startsWith(target) || !Files.isDirectory(root)) {
			return null;
		}
		monitor.setMessage("Checking cached " + spec.owner() + "/" + spec.repo() + "@" + ref);
		TreeHash hash = hashTree(root, monitor);
		if (!properties.getProperty("sha256", "").equals(hash.sha256()) ||
			!properties.getProperty("fileCount", "").equals(Integer.toString(hash.fileCount())) ||
			!properties.getProperty("byteCount", "").equals(Long.toString(hash.byteCount()))) {
			return null;
		}
		return root;
	}

	private static void writeCacheManifest(Path target, Path root, GithubRepoSpec spec, String ref,
			TaskMonitor monitor) throws IOException, CancelledException {
		monitor.setMessage("Hashing downloaded " + spec.owner() + "/" + spec.repo() + "@" + ref);
		TreeHash hash = hashTree(root, monitor);
		if (hash.fileCount() < 1) {
			throw new IOException("Downloaded GitHub archive did not contain files");
		}
		Properties properties = new Properties();
		properties.setProperty("version", CACHE_VERSION);
		properties.setProperty("owner", spec.owner());
		properties.setProperty("repo", spec.repo());
		properties.setProperty("ref", ref);
		properties.setProperty("root", target.relativize(root).toString());
		properties.setProperty("sha256", hash.sha256());
		properties.setProperty("fileCount", Integer.toString(hash.fileCount()));
		properties.setProperty("byteCount", Long.toString(hash.byteCount()));

		Path manifest = target.resolve(CACHE_MANIFEST);
		Path tmp = target.resolve(CACHE_MANIFEST + ".tmp");
		try (Writer writer = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
			properties.store(writer, "Embedding BSim GitHub cache");
		}
		try {
			Files.move(tmp, manifest, StandardCopyOption.REPLACE_EXISTING,
				StandardCopyOption.ATOMIC_MOVE);
		}
		catch (AtomicMoveNotSupportedException e) {
			Files.move(tmp, manifest, StandardCopyOption.REPLACE_EXISTING);
		}
	}

	private static TreeHash hashTree(Path root, TaskMonitor monitor)
			throws IOException, CancelledException {
		List<Path> files;
		try (var stream = Files.walk(root)) {
			files = stream.filter(Files::isRegularFile)
					.sorted(Comparator.comparing(path -> root.relativize(path).toString()))
					.toList();
		}
		MessageDigest digest = HashUtilities.sha256Digest();
		byte[] buffer = new byte[64 * 1024];
		int count = 0;
		long bytes = 0;
		monitor.initialize(files.size());
		ProgressEstimate eta = ProgressEstimate.start(files.size());
		for (Path file : files) {
			monitor.checkCancelled();
			String relative = root.relativize(file).toString().replace('\\', '/');
			eta.setMessage(monitor, "Hashing " + relative);
			long size = Files.size(file);
			updateDigest(digest, relative);
			updateDigest(digest, Long.toString(size));
			try (InputStream input = Files.newInputStream(file)) {
				int read;
				while ((read = input.read(buffer)) >= 0) {
					monitor.checkCancelled();
					digest.update(buffer, 0, read);
				}
			}
			count++;
			bytes += size;
			eta.increment(monitor);
		}
		return new TreeHash(HashUtilities.digestHex(digest), count, bytes);
	}

	private static void updateDigest(MessageDigest digest, String text) {
		digest.update(text.getBytes(StandardCharsets.UTF_8));
		digest.update((byte) 0);
	}

	private static HttpClient createClient() {
		return HttpClient.newBuilder()
				.version(HttpClient.Version.HTTP_1_1)
				.connectTimeout(Duration.ofSeconds(10))
				.followRedirects(HttpClient.Redirect.NORMAL)
				.build();
	}

	private static void deleteDirectory(Path path, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (!Files.exists(path)) {
			return;
		}
		try (var stream = Files.walk(path)) {
			for (Path entry : stream.sorted(Comparator.reverseOrder()).toList()) {
				monitor.checkCancelled();
				Files.deleteIfExists(entry);
			}
		}
	}

	private record TreeHash(String sha256, int fileCount, long byteCount) {
	}

	private record CurlResult(int exitCode, String stderr) {
	}

	public interface ArchiveDownloadStrategy {
		String name();

		void download(String owner, String repo, String ref, Path archive, int attempt,
				TaskMonitor monitor)
				throws IOException, InterruptedException, CancelledException;
	}

	public interface SourceTreeFallbackStrategy {
		String name();

		void fetch(String owner, String repo, String ref, Path root, TaskMonitor monitor)
				throws IOException, InterruptedException, CancelledException;
	}

	private final class RawSourceTreeFallbackStrategy implements SourceTreeFallbackStrategy {
		@Override
		public String name() {
			return "GitHub raw source tree";
		}

		@Override
		public void fetch(String owner, String repo, String ref, Path root, TaskMonitor monitor)
				throws IOException, InterruptedException, CancelledException {
			Files.createDirectories(root);
			monitor.setMessage("Listing C/C++ files in " + owner + "/" + repo + "@" + ref);
			HttpResponse<String> response = sendCancellable(
				githubJsonRequest(treeUri(owner, repo, ref)).GET().build(),
				HttpResponse.BodyHandlers.ofString(), monitor);
			if (response.statusCode() < 200 || response.statusCode() >= 300) {
				throw new GitHubHttpException(response.statusCode(), treeUri(owner, repo, ref));
			}
			JsonObject object = JsonParser.parseString(response.body()).getAsJsonObject();
			if (object.has("truncated") && object.get("truncated").getAsBoolean()) {
				throw new IOException("GitHub tree response was truncated for " + owner + "/" +
					repo + "@" + ref);
			}
			JsonArray tree = object.getAsJsonArray("tree");
			if (tree == null) {
				throw new IOException("GitHub tree response did not include tree entries for " +
					owner + "/" + repo + "@" + ref);
			}

			List<RawSourceEntry> entries = new ArrayList<>();
			for (JsonElement element : tree) {
				JsonObject entry = element.getAsJsonObject();
				if (!"blob".equals(jsonString(entry, "type"))) {
					continue;
				}
				String path = jsonString(entry, "path");
				long size = entry.has("size") ? entry.get("size").getAsLong() : -1;
				if (path.isBlank() || size > RAW_FALLBACK_MAX_FILE_BYTES ||
					!isRawFallbackSourcePath(path)) {
					continue;
				}
				entries.add(new RawSourceEntry(path, size));
			}
			if (entries.isEmpty()) {
				throw new IOException("GitHub raw source fallback found no C/C++ files in " +
					owner + "/" + repo + "@" + ref);
			}

			monitor.initialize(entries.size());
			ProgressEstimate eta = ProgressEstimate.start(entries.size());
			for (RawSourceEntry entry : entries) {
				monitor.checkCancelled();
				eta.setMessage(monitor, "Downloading " + entry.path());
				downloadRawFile(owner, repo, ref, root, entry.path(), monitor);
				eta.increment(monitor);
			}
		}
	}

	private void downloadRawFile(String owner, String repo, String ref, Path root, String path,
			TaskMonitor monitor) throws IOException, InterruptedException, CancelledException {
		URI uri = rawFileUri(owner, repo, ref, path);
		HttpResponse<byte[]> response = sendCancellable(
			HttpRequest.newBuilder(uri)
					.version(HttpClient.Version.HTTP_1_1)
					.timeout(REQUEST_TIMEOUT)
					.header("Accept", "application/octet-stream")
					.header("User-Agent", "Ghidra-BSimEmbedding")
					.GET()
					.build(),
			HttpResponse.BodyHandlers.ofByteArray(), monitor);
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			throw new GitHubHttpException(response.statusCode(), uri);
		}
		Path output = root.resolve(path).normalize();
		if (!output.startsWith(root)) {
			throw new IOException("Unsafe GitHub raw path: " + path);
		}
		Files.createDirectories(output.getParent());
		Files.write(output, response.body());
	}

	private static boolean isRawFallbackSourcePath(String path) {
		String[] parts = path.split("/");
		for (int i = 0; i < parts.length - 1; i++) {
			String directory = parts[i];
			if (RAW_FALLBACK_IGNORED_DIRECTORIES.contains(directory) ||
				directory.startsWith("cmake-build-")) {
				return false;
			}
		}
		String lower = path.toLowerCase();
		return RAW_FALLBACK_EXTENSIONS.stream().anyMatch(lower::endsWith);
	}

	private static String jsonString(JsonObject object, String name) {
		JsonElement element = object.get(name);
		return element == null || element.isJsonNull() ? "" : element.getAsString();
	}

	private record RawSourceEntry(String path, long size) {
	}

	private static final class GitHubHttpException extends IOException {
		private final int statusCode;

		private GitHubHttpException(int statusCode, URI uri) {
			super("GitHub returned HTTP " + statusCode + " for " + uri);
			this.statusCode = statusCode;
		}

		private int statusCode() {
			return statusCode;
		}
	}

	private static final class ArchiveValidationException extends IOException {
		private ArchiveValidationException(String message, Throwable cause) {
			super(message, cause);
		}
	}

	private record GithubRepoSpec(String owner, String repo, String ref) {
		private static GithubRepoSpec parse(String text) {
			String ref = "";
			String url = text.trim();
			int hashIndex = url.indexOf('#');
			if (hashIndex >= 0) {
				ref = url.substring(hashIndex + 1).trim();
				url = url.substring(0, hashIndex);
			}
			URI uri = URI.create(url);
			if (!"github.com".equalsIgnoreCase(uri.getHost())) {
				throw new IllegalArgumentException("Only github.com URLs are supported");
			}
			String[] parts = uri.getPath().replaceFirst("^/", "").split("/");
			if (parts.length < 2) {
				throw new IllegalArgumentException("GitHub URL must include owner and repo");
			}
			String repo = parts[1].endsWith(".git") ?
				parts[1].substring(0, parts[1].length() - 4) : parts[1];
			if (ref.isBlank() && parts.length >= 4 && "tree".equals(parts[2])) {
				StringBuilder builder = new StringBuilder(parts[3]);
				for (int i = 4; i < parts.length; i++) {
					builder.append('/').append(parts[i]);
				}
				ref = builder.toString();
			}
			return new GithubRepoSpec(parts[0], repo, ref);
		}
	}
}
