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
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.Comparator;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class LocalGitRepositoryFetcher {
	private static final String CACHE_MANIFEST = ".bsimembedding-local-git-cache.properties";
	private static final String CACHE_VERSION = "1";

	ResolvedSourceRepo fetch(RepoIngestSource source, Path cacheDirectory, TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException {
		Path repoPath = source.localPath().toAbsolutePath().normalize();
		if (!Files.exists(repoPath)) {
			throw new IOException("Local git repository does not exist: " + repoPath);
		}
		String requestedRef = source.gitRef().isBlank() ? "HEAD" : source.gitRef();

		monitor.setMessage("Resolving local git " + repoPath);
		String commit = runGit(repoPath, monitor, "rev-parse", "--verify", requestedRef + "^{commit}")
				.trim();
		if (commit.isBlank()) {
			throw new IOException("Unable to resolve git ref " + requestedRef + " in " + repoPath);
		}
		String remote = runGitAllowFailure(repoPath, monitor, "config", "--get", "remote.origin.url")
				.trim();
		String sourceUri = !remote.isBlank() ? normalizeRemoteUrl(remote) :
			repoPath.toUri().toString();
		String repository = !source.repositoryLabel().isBlank() ? source.repositoryLabel() :
			defaultRepositoryLabel(sourceUri, repoPath);
		String reference = requestedRef + "@" + shortCommit(commit);

		Path target = cacheDirectory.resolve("local-git-" +
			HashUtilities.md5Hex(sourceUri + "\n" + commit)).toAbsolutePath();
		Path cachedRoot = validateCache(target, sourceUri, repository, requestedRef, commit, monitor);
		if (cachedRoot != null) {
			monitor.setMessage("Using cached local git " + repository + "@" + shortCommit(commit));
			return new ResolvedSourceRepo(cachedRoot, sourceUri, repository, reference, commit);
		}

		deleteDirectory(target, monitor);
		Files.createDirectories(target);
		Path root = target.resolve("tree");
		Files.createDirectories(root);
		Path zip = target.resolve("archive.zip");
		Path gitLog = target.resolve("git-archive.log");
		monitor.setMessage("Exporting local git " + repository + "@" + shortCommit(commit));
		runGitToLog(repoPath, gitLog, monitor, "archive", "--format=zip", "--output",
			zip.toString(), commit);

		monitor.setMessage("Extracting local git " + repository + "@" + shortCommit(commit));
		try (InputStream stream = Files.newInputStream(zip)) {
			unzip(stream, root, monitor);
		}
		Files.deleteIfExists(zip);
		Files.deleteIfExists(gitLog);

		writeCacheManifest(target, root, sourceUri, repository, requestedRef, commit, monitor);
		return new ResolvedSourceRepo(root, sourceUri, repository, reference, commit);
	}

	private static Path validateCache(Path target, String sourceUri, String repository,
			String requestedRef, String commit, TaskMonitor monitor)
			throws IOException, CancelledException {
		Path manifest = target.resolve(CACHE_MANIFEST);
		if (!Files.isRegularFile(manifest)) {
			return null;
		}
		Properties properties = new Properties();
		try (Reader reader = Files.newBufferedReader(manifest, StandardCharsets.UTF_8)) {
			properties.load(reader);
		}
		if (!CACHE_VERSION.equals(properties.getProperty("version")) ||
			!sourceUri.equals(properties.getProperty("sourceUri")) ||
			!repository.equals(properties.getProperty("repository")) ||
			!requestedRef.equals(properties.getProperty("requestedRef")) ||
			!commit.equals(properties.getProperty("commit"))) {
			return null;
		}
		Path root = target.resolve(properties.getProperty("root", "")).normalize();
		if (!root.startsWith(target) || !Files.isDirectory(root)) {
			return null;
		}
		monitor.setMessage("Checking cached local git export");
		TreeHash hash = hashTree(root, monitor);
		if (!properties.getProperty("sha256", "").equals(hash.sha256()) ||
			!properties.getProperty("fileCount", "").equals(Integer.toString(hash.fileCount())) ||
			!properties.getProperty("byteCount", "").equals(Long.toString(hash.byteCount()))) {
			return null;
		}
		return root;
	}

	private static void writeCacheManifest(Path target, Path root, String sourceUri,
			String repository, String requestedRef, String commit, TaskMonitor monitor)
			throws IOException, CancelledException {
		monitor.setMessage("Hashing local git export");
		TreeHash hash = hashTree(root, monitor);
		if (hash.fileCount() < 1) {
			throw new IOException("Local git export did not contain files");
		}
		Properties properties = new Properties();
		properties.setProperty("version", CACHE_VERSION);
		properties.setProperty("sourceUri", sourceUri);
		properties.setProperty("repository", repository);
		properties.setProperty("requestedRef", requestedRef);
		properties.setProperty("commit", commit);
		properties.setProperty("root", target.relativize(root).toString());
		properties.setProperty("sha256", hash.sha256());
		properties.setProperty("fileCount", Integer.toString(hash.fileCount()));
		properties.setProperty("byteCount", Long.toString(hash.byteCount()));

		Path manifest = target.resolve(CACHE_MANIFEST);
		Path tmp = target.resolve(CACHE_MANIFEST + ".tmp");
		try (Writer writer = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
			properties.store(writer, "Embedding BSim local git cache");
		}
		moveReplacing(tmp, manifest);
	}

	private static String runGit(Path repoPath, TaskMonitor monitor, String... args)
			throws IOException, InterruptedException, CancelledException {
		GitResult result = runGitCommand(repoPath, null, monitor, args);
		if (result.exitCode() != 0) {
			throw new IOException("git " + String.join(" ", args) + " failed in " + repoPath +
				": " + result.output());
		}
		return result.output();
	}

	private static String runGitAllowFailure(Path repoPath, TaskMonitor monitor, String... args)
			throws IOException, InterruptedException, CancelledException {
		return runGitCommand(repoPath, null, monitor, args).output();
	}

	private static void runGitToLog(Path repoPath, Path logFile, TaskMonitor monitor, String... args)
			throws IOException, InterruptedException, CancelledException {
		GitResult result = runGitCommand(repoPath, logFile, monitor, args);
		if (result.exitCode() != 0) {
			throw new IOException("git " + String.join(" ", args) + " failed in " + repoPath +
				": " + result.output());
		}
	}

	private static GitResult runGitCommand(Path repoPath, Path logFile, TaskMonitor monitor,
			String... args) throws IOException, InterruptedException, CancelledException {
		String[] command = new String[args.length + 3];
		command[0] = "git";
		command[1] = "-C";
		command[2] = repoPath.toString();
		System.arraycopy(args, 0, command, 3, args.length);
		ProcessBuilder builder = new ProcessBuilder(command);
		builder.redirectErrorStream(true);
		if (logFile != null) {
			builder.redirectOutput(logFile.toFile());
		}
		Process process = builder.start();
		while (true) {
			try {
				monitor.checkCancelled();
				if (process.waitFor(250, TimeUnit.MILLISECONDS)) {
					break;
				}
			}
			catch (CancelledException e) {
				process.destroyForcibly();
				throw e;
			}
		}
		String output = "";
		if (logFile == null) {
			output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
		}
		else if (Files.isRegularFile(logFile)) {
			output = Files.readString(logFile, StandardCharsets.UTF_8);
		}
		return new GitResult(process.exitValue(), output.trim());
	}

	private static void unzip(InputStream stream, Path target, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (ZipInputStream zip = new ZipInputStream(stream)) {
			ZipEntry entry;
			while ((entry = zip.getNextEntry()) != null) {
				monitor.checkCancelled();
				Path output = target.resolve(entry.getName()).normalize();
				if (!output.startsWith(target)) {
					throw new IOException("Unsafe git archive entry: " + entry.getName());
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
		Path tmp = output.resolveSibling(output.getFileName() + ".tmp");
		byte[] buffer = new byte[64 * 1024];
		try (OutputStream out = Files.newOutputStream(tmp)) {
			int read;
			while ((read = input.read(buffer)) >= 0) {
				monitor.checkCancelled();
				out.write(buffer, 0, read);
			}
		}
		moveReplacing(tmp, output);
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

	private static void updateDigest(MessageDigest digest, String text) {
		digest.update(text.getBytes(StandardCharsets.UTF_8));
		digest.update((byte) 0);
	}

	private static void moveReplacing(Path source, Path target) throws IOException {
		try {
			Files.move(source, target, StandardCopyOption.REPLACE_EXISTING,
				StandardCopyOption.ATOMIC_MOVE);
		}
		catch (AtomicMoveNotSupportedException e) {
			Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
		}
	}

	private static String normalizeRemoteUrl(String remote) {
		String text = remote.trim();
		if (text.matches("git@github\\.com:[^/]+/[^/]+(\\.git)?")) {
			text = text.replaceFirst("git@github\\.com:", "https://github.com/");
		}
		if (text.endsWith(".git")) {
			text = text.substring(0, text.length() - 4);
		}
		return text;
	}

	private static String defaultRepositoryLabel(String sourceUri, Path repoPath) {
		try {
			URI uri = URI.create(sourceUri);
			if (uri.getPath() != null) {
				String path = uri.getPath().replaceFirst("^/", "");
				String[] parts = path.split("/");
				if (parts.length >= 2 && "github.com".equalsIgnoreCase(uri.getHost())) {
					return parts[parts.length - 2] + "/" + parts[parts.length - 1];
				}
			}
		}
		catch (RuntimeException e) {
			// Fall back to directory naming below.
		}
		String name = repoPath.getFileName() == null ? repoPath.toString() :
			repoPath.getFileName().toString();
		return name.endsWith(".git") ? name.substring(0, name.length() - 4) : name;
	}

	private static String shortCommit(String commit) {
		return commit.length() <= 12 ? commit : commit.substring(0, 12);
	}

	private record GitResult(int exitCode, String output) {
	}

	private record TreeHash(String sha256, int fileCount, long byteCount) {
	}
}
