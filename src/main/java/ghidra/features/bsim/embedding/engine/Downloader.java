package ghidra.features.bsim.embedding.engine;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static java.nio.file.StandardOpenOption.*;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

/** Resumes partial downloads and publishes only files that match their manifest entries. */
final class Downloader {
	private static final Duration HTTP_TIMEOUT = Duration.ofMinutes(2);
	private static final Duration SCRATCH_MAX_AGE = Duration.ofDays(1);
	private static final long NO_BODY_READ = Long.MIN_VALUE;
	private final HttpClient client;
	private final String baseUrl;
	private final Path downloads;
	private final Duration bodyIdleTimeout;

	Downloader(HttpClient client, String baseUrl, Path downloads) {
		this(client, baseUrl, downloads, HTTP_TIMEOUT);
	}

	Downloader(HttpClient client, String baseUrl, Path downloads, Duration bodyIdleTimeout) {
		this.client = client;
		this.baseUrl = baseUrl;
		this.downloads = downloads;
		this.bodyIdleTimeout = bodyIdleTimeout;
	}

	static String fileUrl(String baseUrl, String name) {
		return baseUrl.replaceFirst("/+$", "") + "/" + name;
	}

	String artifactUrl(ManifestFile file) {
		if (EngineDefaults.DEFAULT_BASE_URL.equals(baseUrl) && file.kind() != ManifestFile.Kind.MODEL) {
			return fileUrl(EngineDefaults.SERVER_ARCHIVE_BASE_URL, file.name());
		}
		return fileUrl(baseUrl, file.name());
	}

	BasicFileAttributes download(ManifestFile file, Path target, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		return download(file, target, target.getParent(), progress, cancelled);
	}

	void downloadArchive(ManifestFile file, Path snapshot, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		download(file, snapshot, downloads, progress, cancelled);
	}

	void retainArchive(ManifestFile file, Path snapshot) throws IOException {
		Path target = downloads.resolve(file.name());
		EngineFiles.locked(target, () -> false, () -> {
			try {
				Files.move(snapshot, target, ATOMIC_MOVE, REPLACE_EXISTING);
			}
			catch (AtomicMoveNotSupportedException e) {
				Path staging = Files.createTempFile(downloads, file.name() + ".receiving.", ".part");
				try {
					Files.copy(snapshot, staging, REPLACE_EXISTING);
					Files.move(staging, target, ATOMIC_MOVE, REPLACE_EXISTING);
				}
				finally {
					Files.deleteIfExists(staging);
				}
			}
			return null;
		});
	}

	private BasicFileAttributes download(ManifestFile file, Path target, Path resumeFolder,
			ProgressListener progress, BooleanSupplier cancelled) throws IOException {
		try {
			return EngineFiles.locked(downloads.resolve(file.name()), cancelled,
				() -> downloadLocked(file, target, resumeFolder, progress, cancelled));
		}
		catch (IOException e) {
			throw new IOException("Could not download " + file.name() + ": " +
				Objects.toString(e.getMessage(), e.getClass().getSimpleName()), e);
		}
	}

	private BasicFileAttributes downloadLocked(ManifestFile file, Path target, Path resumeFolder,
			ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		Path folder = target.getParent();
		Files.createDirectories(folder);
		Pattern names = scratchNames(file, "\\.[0-9]+\\.part");
		List<Path> candidates = new ArrayList<>(scratch(folder, names));
		if (!folder.equals(downloads)) {
			candidates.addAll(scratch(downloads, names));
		}
		Path part = null;
		long largest = 0;
		for (Path candidate : candidates) {
			long size = Files.size(candidate);
			if (size > largest && size <= file.size()) {
				part = candidate;
				largest = size;
			}
		}
		String prefix = file.name() + ".receiving.";
		Path receiving = Files.createTempFile(folder, prefix, ".part");
		AtomicBoolean readerStopped = new AtomicBoolean(true);
		boolean discardPartial = false;
		try {
			if (part != null) {
				try {
					Files.move(part, receiving, ATOMIC_MOVE, REPLACE_EXISTING);
				}
				catch (AtomicMoveNotSupportedException e) {
					if (part.getParent().equals(folder)) {
						throw e;
					}
					// The old shared downloads directory can be on a different filesystem.
				}
			}
			transfer(file, receiving, progress, cancelled, readerStopped);
			if (Files.size(receiving) != file.size()) {
				throw new IOException("download ended before the expected size");
			}
			BasicFileAttributes attributes = verifiedAttributes(receiving, file, cancelled);
			if (attributes == null) {
				throw new InvalidDownload("SHA-256 checksum mismatch");
			}
			checkCancelled(cancelled);
			// The caller owns the target acquisition lock and already ruled out a verified file.
			Files.move(receiving, target, ATOMIC_MOVE, REPLACE_EXISTING);
			for (Path orphan : candidates) {
				Files.deleteIfExists(orphan);
			}
			return attributes;
		}
		catch (InvalidDownload e) {
			Files.deleteIfExists(receiving);
			throw e;
		}
		catch (CancellationException e) {
			discardPartial = !progress.keepPartialDownloadOnCancel();
			if (discardPartial) {
				try {
					Files.deleteIfExists(receiving);
				}
				catch (IOException cleanup) {
					e.addSuppressed(cleanup);
				}
			}
			throw e;
		}
		finally {
			// A reader that ignores interruption can still have an open descriptor. Leave its
			// file outside the resumable namespace so a retry cannot publish that inode.
			if (!discardPartial && readerStopped.get() && Files.exists(receiving, NOFOLLOW_LINKS)) {
				if (Files.size(receiving) == 0) {
					Files.deleteIfExists(receiving);
				}
				else {
					String suffix = receiving.getFileName().toString().substring(prefix.length());
					Path reusable = resumeFolder.resolve(file.name() + "." + suffix);
					try {
						Files.move(receiving, reusable, ATOMIC_MOVE);
					}
					catch (AtomicMoveNotSupportedException e) {
						if (resumeFolder.equals(folder)) {
							throw e;
						}
						// A nested cache mount may put scratch and extraction on different volumes.
						Files.move(receiving, reusable);
					}
				}
			}
		}
	}

	private static Pattern scratchNames(ManifestFile file, String suffix) {
		return Pattern.compile(Pattern.quote(file.name()) + suffix);
	}

	private static List<Path> scratch(Path folder, Pattern name) throws IOException {
		if (!Files.isDirectory(folder)) {
			return List.of();
		}
		try (var candidates = Files.list(folder)) {
			return candidates.filter(path -> name.matcher(path.getFileName().toString()).matches())
				.filter(path -> Files.isRegularFile(path, NOFOLLOW_LINKS)).sorted().toList();
		}
	}

	void cleanScratch(ManifestFile file, Path target, Path cacheRoot, BooleanSupplier cancelled)
			throws IOException {
		Pattern names = scratchNames(file, "\\.(?:[0-9]+\\.(?:part|publish)|receiving\\.[0-9]+\\.part)");
		Instant cutoff = Instant.now().minus(SCRATCH_MAX_AGE);
		List<Path> folders = new ArrayList<>();
		for (Path folder : List.of(downloads, target.getParent())) {
			if (!folders.contains(folder) && Files.isDirectory(folder) &&
				folder.toRealPath().startsWith(cacheRoot.toRealPath())) {
				folders.add(folder);
			}
		}
		if (folders.isEmpty() || (Files.exists(downloads, NOFOLLOW_LINKS) &&
			!downloads.toRealPath().startsWith(cacheRoot.toRealPath()))) {
			return;
		}
		List<Path> stale = new ArrayList<>();
		for (Path folder : folders) {
			for (Path candidate : scratch(folder, names)) {
				if (isStale(candidate, cutoff)) {
					stale.add(candidate);
				}
			}
		}
		if (stale.isEmpty()) {
			return;
		}
		EngineFiles.tryLocked(downloads.resolve(file.name()), cancelled, () -> {
			Path root = cacheRoot.toRealPath();
			for (Path candidate : stale) {
				checkCancelled(cancelled);
				if (candidate.getParent().toRealPath().startsWith(root) && isStale(candidate, cutoff)) {
					Files.deleteIfExists(candidate);
				}
			}
			return target;
		});
	}

	private static boolean isStale(Path candidate, Instant cutoff) throws IOException {
		try {
			var attrs = Files.readAttributes(candidate, BasicFileAttributes.class, NOFOLLOW_LINKS);
			return attrs.isRegularFile() && attrs.lastModifiedTime().toInstant().isBefore(cutoff);
		}
		catch (NoSuchFileException e) {
			return false;
		}
	}

	private void transfer(ManifestFile file, Path part, ProgressListener progress,
			BooleanSupplier cancelled, AtomicBoolean readerStopped) throws IOException {
		checkCancelled(cancelled);
		// The HTTP stream can block waiting for bytes. Interrupt its reader when the caller cancels.
		AtomicLong readStarted = new AtomicLong(NO_BODY_READ);
		AtomicBoolean stopping = new AtomicBoolean();
		BooleanSupplier stopRequested = () -> stopping.get() || cancelled.getAsBoolean();
		FutureTask<Void> task = new FutureTask<>(() -> {
			long offset = Files.size(part);
			if (offset < file.size() &&
				!receive(file, part, offset, progress, stopRequested, readStarted)) {
				checkCancelled(stopRequested);
				try (var ignored = Files.newOutputStream(part, WRITE, TRUNCATE_EXISTING)) {
					// Discard the rejected partial before retrying without Range.
				}
				receive(file, part, 0, progress, stopRequested, readStarted);
			}
			return null;
		});
		Thread reader = Thread.ofVirtual().start(task);
		try {
			while (true) {
				checkCancelled(cancelled);
				try {
					task.get(100, TimeUnit.MILLISECONDS);
					return;
				}
				catch (TimeoutException ignored) {
					long started = readStarted.get();
					if (started != NO_BODY_READ && System.nanoTime() - started >=
						bodyIdleTimeout.toNanos() && started == readStarted.get()) {
						throw new IOException("HTTP response body timed out");
					}
				}
			}
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new CancellationException("Download interrupted.");
		}
		catch (ExecutionException e) {
			if (e.getCause() instanceof IOException io) {
				throw io;
			}
			if (e.getCause() instanceof RuntimeException runtime) {
				throw runtime;
			}
			if (e.getCause() instanceof Error error) {
				throw error;
			}
			throw new IOException("HTTP transfer failed", e.getCause());
		}
		finally {
			stopping.set(true);
			if (!task.isDone()) {
				task.cancel(true);
			}
			boolean interrupted = Thread.interrupted();
			try {
				reader.join(Duration.ofSeconds(1));
			}
			catch (InterruptedException e) {
				interrupted = true;
			}
			readerStopped.set(!reader.isAlive());
			if (interrupted) {
				Thread.currentThread().interrupt();
			}
		}
	}

	// Returns false only when the server rejects the requested range.
	private boolean receive(ManifestFile file, Path part, long offset, ProgressListener progress,
			BooleanSupplier cancelled, AtomicLong readStarted) throws IOException, InterruptedException {
		HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(artifactUrl(file)))
			.timeout(HTTP_TIMEOUT);
		if (offset > 0) {
			request.header("Range", "bytes=" + offset + "-");
		}
		HttpResponse<InputStream> response =
			client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
		try (var body = response.body()) {
			int status = response.statusCode();
			if (status == 200) {
				offset = 0;
			}
			else if (status == 206 && offset > 0) {
				String expected = "bytes " + offset + "-" + (file.size() - 1) + "/" + file.size();
				if (!response.headers().firstValue("Content-Range").orElse("").equals(expected)) {
					return false;
				}
			}
			else if (status == 416 && offset > 0) {
				return false;
			}
			else {
				throw new IOException("HTTP " + status);
			}
			checkCancelled(cancelled);
			try (var out = Files.newOutputStream(part, WRITE, offset == 0 ? TRUNCATE_EXISTING : APPEND)) {
				progress.progress(file.name(), offset, file.size());
				byte[] buffer = new byte[64 * 1024];
				long done = offset;
				while (true) {
					checkCancelled(cancelled);
					readStarted.set(System.nanoTime());
					int read;
					try {
						read = body.read(buffer);
					}
					finally {
						readStarted.set(NO_BODY_READ);
					}
					if (read < 0) {
						return true;
					}
					checkCancelled(cancelled);
					if (read > file.size() - done) {
						throw new InvalidDownload("download exceeds the expected size");
					}
					out.write(buffer, 0, read);
					done += read;
					progress.progress(file.name(), done, file.size());
				}
			}
		}
	}

	static BasicFileAttributes verifiedAttributes(Path path, ManifestFile file,
			BooleanSupplier cancelled) throws IOException {
		var before = Files.readAttributes(path, BasicFileAttributes.class);
		if (!before.isRegularFile() || before.size() != file.size()) {
			return null;
		}
		try (var input = Files.newInputStream(path)) {
			if (!FileDigest.copy(input, file.size(), OutputStream.nullOutputStream(), cancelled)
				.equals(file.sha256()) || input.read() != -1) {
				return null;
			}
		}
		catch (EOFException e) {
			return null;
		}
		return sameFile(before, Files.readAttributes(path, BasicFileAttributes.class)) ? before : null;
	}

	static boolean sameFile(BasicFileAttributes before, BasicFileAttributes after) {
		return after.isRegularFile() && before.size() == after.size() &&
			before.lastModifiedTime().equals(after.lastModifiedTime()) &&
			Objects.equals(before.fileKey(), after.fileKey());
	}

	static void checkCancelled(BooleanSupplier cancelled) {
		if (Thread.currentThread().isInterrupted() || cancelled.getAsBoolean()) {
			throw new CancellationException("Engine file acquisition cancelled.");
		}
	}

	private static final class InvalidDownload extends IOException {
		InvalidDownload(String message) {
			super(message);
		}
	}
}
