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
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class SourceScanCache {

	private static final String VERSION = "1";
	private static final String MANIFEST_FILE = "scan.properties";
	private static final String ROWS_FILE = "functions.tsv";

	private SourceScanCache() {
	}

	public static SourceScanResult load(ResolvedSourceRepo repo, long maxFileBytes, String fingerprint,
			Path cacheRoot, TaskMonitor monitor) throws IOException, CancelledException {
		Path cacheDirectory = cacheDirectory(repo, maxFileBytes, cacheRoot);
		Path manifestFile = cacheDirectory.resolve(MANIFEST_FILE);
		if (!Files.isRegularFile(manifestFile)) {
			return null;
		}
		Properties properties = new Properties();
		try (Reader reader = Files.newBufferedReader(manifestFile, StandardCharsets.UTF_8)) {
			properties.load(reader);
		}
		if (!matches(properties, repo, maxFileBytes, fingerprint)) {
			return null;
		}
		Path rowsFile = cacheDirectory.resolve(properties.getProperty("rowsFile", ROWS_FILE));
		if (!Files.isRegularFile(rowsFile)) {
			return null;
		}

		monitor.checkCancelled();
		monitor.setMessage("Loading cached source parse");
		try {
			List<BsimLikeFunction> functions = new ArrayList<>();
			long fileSize = Math.max(1, Files.size(rowsFile));
			long progress = 0;
			monitor.setIndeterminate(false);
			monitor.initialize(fileSize);
			try (BufferedReader reader =
				Files.newBufferedReader(rowsFile, StandardCharsets.UTF_8)) {
				String line;
				while ((line = reader.readLine()) != null) {
					monitor.checkCancelled();
					progress += line.length() + 1L;
					if (line.isBlank() || line.startsWith("#")) {
						monitor.setProgress(Math.min(progress, fileSize));
						continue;
					}
					functions.add(parseFunction(line));
					if (functions.size() % 1000 == 0) {
						monitor.setMessage("Loading cached source parse (" + functions.size() +
							" functions)");
					}
					monitor.setProgress(Math.min(progress, fileSize));
				}
			}
			return new SourceScanResult(repo,
				SourceLanguage.valueOf(properties.getProperty("primaryLanguage")),
				Integer.parseInt(properties.getProperty("scannedFiles")),
				Integer.parseInt(properties.getProperty("skippedFiles")),
				functions);
		}
		catch (RuntimeException e) {
			throw new IOException("Invalid source scan cache", e);
		}
	}

	public static void save(SourceScanResult result, long maxFileBytes, String fingerprint, Path cacheRoot,
			TaskMonitor monitor) throws IOException, CancelledException {
		monitor.checkCancelled();
		monitor.setMessage("Writing source parse cache");
		monitor.initialize(result.functions().size());
		ProgressEstimate eta = ProgressEstimate.start(result.functions().size());
		Path cacheDirectory = cacheDirectory(result.repo(), maxFileBytes, cacheRoot);
		Files.createDirectories(cacheDirectory);

		Path rowsTemp = cacheDirectory.resolve(ROWS_FILE + ".tmp");
		try (BufferedWriter writer = Files.newBufferedWriter(rowsTemp, StandardCharsets.UTF_8)) {
			writer.write("# Embedding BSim source scan cache v1");
			writer.newLine();
			for (BsimLikeFunction function : result.functions()) {
				monitor.checkCancelled();
				eta.setMessage(monitor, "Caching parsed " + function.functionName());
				writer.write(formatFunction(function));
				writer.newLine();
				eta.increment(monitor);
			}
		}
		moveReplacing(rowsTemp, cacheDirectory.resolve(ROWS_FILE));

		Properties properties = new Properties();
		properties.setProperty("version", VERSION);
		properties.setProperty("sourceUri", result.repo().sourceUri());
		properties.setProperty("repository", result.repo().repository());
		properties.setProperty("reference", result.repo().reference());
		properties.setProperty("root", normalizedRoot(result.repo()));
		properties.setProperty("maxFileBytes", Long.toString(maxFileBytes));
		properties.setProperty("fingerprint", fingerprint);
		properties.setProperty("primaryLanguage", result.primaryLanguage().name());
		properties.setProperty("scannedFiles", Integer.toString(result.scannedFiles()));
		properties.setProperty("skippedFiles", Integer.toString(result.skippedFiles()));
		properties.setProperty("rowsFile", ROWS_FILE);
		Path manifestTemp = cacheDirectory.resolve(MANIFEST_FILE + ".tmp");
		try (Writer writer = Files.newBufferedWriter(manifestTemp, StandardCharsets.UTF_8)) {
			properties.store(writer, "Embedding BSim completed source scan cache");
		}
		moveReplacing(manifestTemp, cacheDirectory.resolve(MANIFEST_FILE));
	}

	private static boolean matches(Properties properties, ResolvedSourceRepo repo, long maxFileBytes,
			String fingerprint) {
		return VERSION.equals(properties.getProperty("version")) &&
			repo.sourceUri().equals(properties.getProperty("sourceUri")) &&
			repo.repository().equals(properties.getProperty("repository")) &&
			repo.reference().equals(properties.getProperty("reference")) &&
			normalizedRoot(repo).equals(properties.getProperty("root")) &&
			Long.toString(maxFileBytes).equals(properties.getProperty("maxFileBytes")) &&
			fingerprint.equals(properties.getProperty("fingerprint"));
	}

	private static Path cacheDirectory(ResolvedSourceRepo repo, long maxFileBytes, Path cacheRoot) {
		String key = HashUtilities.md5Hex(repo.sourceUri() + "\n" + repo.repository() + "\n" +
			repo.reference() + "\n" + normalizedRoot(repo) + "\n" + maxFileBytes);
		return cacheRoot.resolve("scan-" + key);
	}

	private static String normalizedRoot(ResolvedSourceRepo repo) {
		return repo.root().toAbsolutePath().normalize().toString();
	}

	private static String formatFunction(BsimLikeFunction function) {
		return String.join("\t",
			"fnv1",
			encode(function.stableId()),
			function.origin().name(),
			function.executableMd5(),
			encode(function.executableName()),
			encode(function.architecture()),
			encode(function.compiler()),
			encode(function.functionName()),
			Long.toUnsignedString(function.address(), 16),
			encode(function.body()),
			encode(function.bodyKind()),
			encode(function.displayBody()),
			encode(function.sourceUri()),
			encode(function.repository()),
			encode(function.reference()),
			encode(function.filePath()),
			Integer.toString(function.startLine()),
			Integer.toString(function.endLine()),
			Integer.toString(function.startByte()),
			Integer.toString(function.endByte()));
	}

	private static BsimLikeFunction parseFunction(String line) throws IOException {
		String[] parts = line.split("\t", -1);
		if (parts.length != 20 || !"fnv1".equals(parts[0])) {
			throw new IOException("Invalid source scan cache record: " + line);
		}
		return new BsimLikeFunction(
			parts[3],
			decode(parts[4]),
			decode(parts[5]),
			decode(parts[6]),
			decode(parts[7]),
			Long.parseUnsignedLong(parts[8], 16),
			decode(parts[9]),
			decode(parts[1]),
			FunctionOrigin.valueOf(parts[2]),
			decode(parts[10]),
			decode(parts[11]),
			decode(parts[12]),
			decode(parts[13]),
			decode(parts[14]),
			decode(parts[15]),
			Integer.parseInt(parts[16]),
			Integer.parseInt(parts[17]),
			Integer.parseInt(parts[18]),
			Integer.parseInt(parts[19]));
	}

	private static String encode(String text) {
		return Base64.getUrlEncoder()
				.withoutPadding()
				.encodeToString(text.getBytes(StandardCharsets.UTF_8));
	}

	private static String decode(String text) {
		return new String(Base64.getUrlDecoder().decode(text), StandardCharsets.UTF_8);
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
}
