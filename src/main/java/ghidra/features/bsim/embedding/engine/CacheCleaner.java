package ghidra.features.bsim.embedding.engine;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

import ghidra.features.bsim.embedding.engine.launcher.AliveLock;
import ghidra.features.bsim.embedding.engine.launcher.PortFile;

/** Lists and removes superseded cached artifacts while keeping run folders and lock files. */
public final class CacheCleaner {
	private static final String ACQUIRE_LOCK_SUFFIX = ".acquire.lock";
	private static final Pattern SHARED_SNAPSHOT = Pattern.compile("\\.archives-[0-9]+");

	private CacheCleaner() {}

	/** A configured cache path would traverse a symbolic link. */
	public static final class LinkedCachePathException extends IOException {
		private LinkedCachePathException() {
			super("The engine cache path goes through a symbolic link. Choose its real directory in Settings.");
		}
	}

	public static long sizeBytes(EngineCache cache) throws IOException {
		requirePlainDirectoryPath(cache.root());
		return visit(cache, cache.root(), false);
	}

	/** Takes a fresh activity snapshot without consulting engine health or contacting a port. */
	public static List<Path> unused(EngineCache cache, EngineManifest current) throws IOException {
		requirePlainDirectoryPath(cache.root().resolve("run"));
		return unused(cache, current, activeConfigKeys(cache));
	}

	public static List<Path> unused(EngineCache cache, EngineManifest current,
			Set<String> runningConfigKeys) throws IOException {
		requirePlainDirectoryPath(cache.root());
		List<Path> candidates = new ArrayList<>();
		Path engineRoot = cache.root().resolve("engine");
		for (Path tag : reporting(engineRoot, () -> directories(engineRoot), List.<Path>of())) {
			String name = tag.getFileName().toString().toLowerCase(Locale.ROOT);
			if (!name.equalsIgnoreCase(current.llamaCppTag()) &&
					runningConfigKeys.stream().noneMatch(key ->
						key.toLowerCase(Locale.ROOT).startsWith(name + "-")) &&
					reporting(tag, () -> hasPayload(tag), false)) {
				candidates.add(tag);
			}
		}

		Set<String> protectedModels = new HashSet<>();
		for (String key : runningConfigKeys) {
			var record = PortFile.readLive(cache.runDir(key).resolve(PortFile.FILE_NAME));
			if (record.isEmpty()) {
				// A start or stop can hold the lifetime lock without a published model name.
				return List.copyOf(candidates);
			}
			protectedModels.add(record.get().modelFile().toLowerCase(Locale.ROOT));
		}
		Path modelRoot = cache.root().resolve("models");
		for (Path modelDir : reporting(modelRoot, () -> directories(modelRoot), List.<Path>of())) {
			for (Path file : reporting(modelDir, () -> children(modelDir), List.<Path>of())) {
				String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
				if (name.endsWith(".gguf") && Files.isRegularFile(file, NOFOLLOW_LINKS) &&
						!protectedModels.contains(name) && !currentModel(cache, current, file)) {
					candidates.add(file);
				}
			}
		}
		return List.copyOf(candidates);
	}

	private static boolean currentModel(EngineCache cache, EngineManifest current, Path file) {
		return current.files().stream().filter(model -> model.kind() == ManifestFile.Kind.MODEL)
			.map(model -> cache.modelFile(current.modelId(), model.name()))
			// Be conservative on case-insensitive filesystems, including macOS.
			.anyMatch(pinned -> pinned.toString().equalsIgnoreCase(file.toString()));
	}

	private static Set<String> activeConfigKeys(EngineCache cache) throws IOException {
		Set<String> active = new HashSet<>();
		Clock clock = Clock.systemUTC();
		for (Path dir : EngineStatus.runDirectories(cache)) {
			if (reporting(dir, () -> AliveLock.liveness(dir) != AliveLock.Liveness.ABSENT ||
					StartLock.state(dir, clock) == StartLock.State.HELD, true)) {
				active.add(dir.getFileName().toString());
			}
		}
		return active;
	}

	/** Deletes only approved candidates that are still unused. A busy acquisition is skipped. */
	public static long deleteUnused(EngineCache cache, EngineManifest current, List<Path> confirmed)
			throws IOException {
		Set<Path> unused = Set.copyOf(unused(cache, current));
		long freed = 0;
		for (Path path : confirmed.stream().distinct().toList()) {
			if (unused.contains(path) && reporting(path, () -> contained(cache, path), false)) {
				Long removed = reporting(path, () -> EngineFiles.tryLockedCreating(path, () -> {
					if (unused(cache, current).contains(path) && contained(cache, path)) {
						return visit(cache, path, true);
					}
					return 0L;
				}), null);
				if (removed != null) {
					freed += removed;
				}
			}
		}
		return freed;
	}

	private static boolean contained(EngineCache cache, Path path) throws IOException {
		Path root = cache.root().toAbsolutePath().normalize();
		Path target = path.toAbsolutePath().normalize();
		if (!target.startsWith(root)) {
			return false;
		}
		try {
			return target.toRealPath().equals(target);
		}
		catch (NoSuchFileException e) {
			return false;
		}
	}

	private static void requirePlainDirectoryPath(Path path) throws IOException {
		Path absolute = path.toAbsolutePath();
		Path current = absolute.getRoot();
		for (Path part : absolute) {
			current = current.resolve(part);
			try {
				var attributes = Files.readAttributes(current, BasicFileAttributes.class, NOFOLLOW_LINKS);
				if (attributes.isSymbolicLink()) {
					throw new LinkedCachePathException();
				}
				if (!attributes.isDirectory()) {
					throw new IOException("Cache directory path contains a non-directory.");
				}
			}
			catch (NoSuchFileException e) {
				// Later components may also be absent in a cache that has not been created.
			}
		}
	}

	private static long visit(EngineCache cache, Path root, boolean delete) throws IOException {
		long[] bytes = { 0 };
		Files.walkFileTree(root, new SimpleFileVisitor<>() {
			@Override
			public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
				if (delete && (!contained(cache, dir) ||
						SHARED_SNAPSHOT.matcher(dir.getFileName().toString()).matches())) {
					return FileVisitResult.SKIP_SUBTREE;
				}
				return FileVisitResult.CONTINUE;
			}

			@Override
			public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
				if (attrs.isRegularFile() &&
						(!delete || !isAcquireLock(file) && contained(cache, file) && Files.deleteIfExists(file))) {
					bytes[0] += attrs.size();
				}
				return FileVisitResult.CONTINUE;
			}

			@Override
			public FileVisitResult visitFileFailed(Path file, IOException e) {
				if (!(e instanceof NoSuchFileException)) {
					warn(file, e);
				}
				return FileVisitResult.CONTINUE;
			}

			@Override
			public FileVisitResult postVisitDirectory(Path dir, IOException e) throws IOException {
				if (e != null && !(e instanceof NoSuchFileException)) {
					warn(dir, e);
				}
				if (delete && contained(cache, dir)) {
					removeIfEmpty(dir);
				}
				return FileVisitResult.CONTINUE;
			}
		});
		return bytes[0];
	}

	private static void removeIfEmpty(Path dir) throws IOException {
		try {
			if (Files.isDirectory(dir, NOFOLLOW_LINKS)) {
				Files.deleteIfExists(dir);
			}
		}
		catch (DirectoryNotEmptyException e) {
			// Persistent acquisition locks and files created by another client remain in place.
		}
	}

	private static boolean hasPayload(Path tag) throws IOException {
		try (var paths = Files.find(tag, Integer.MAX_VALUE,
				(path, attrs) -> attrs.isRegularFile() && !isAcquireLock(path) &&
					!SHARED_SNAPSHOT.matcher(tag.relativize(path).getName(0).toString()).matches())) {
			return paths.findFirst().isPresent();
		}
		catch (NoSuchFileException e) {
			return false;
		}
	}

	private static boolean isAcquireLock(Path path) {
		return path.getFileName().toString().endsWith(ACQUIRE_LOCK_SUFFIX);
	}

	private static List<Path> directories(Path root) throws IOException {
		return children(root).stream().filter(path -> Files.isDirectory(path, NOFOLLOW_LINKS)).toList();
	}

	private static List<Path> children(Path dir) throws IOException {
		if (!Files.isDirectory(dir, NOFOLLOW_LINKS)) {
			return List.of();
		}
		try (var paths = Files.list(dir)) {
			return paths.sorted().toList();
		}
		catch (NoSuchFileException e) {
			return List.of();
		}
	}

	private static <T> T reporting(Path path, EngineFiles.Acquisition<T, IOException> operation, T fallback) {
		try {
			return operation.run();
		}
		catch (IOException | UncheckedIOException | OverlappingFileLockException | SecurityException e) {
			warn(path, e);
			return fallback;
		}
	}

	private static void warn(Path path, Exception error) {
		System.getLogger(CacheCleaner.class.getName()).log(System.Logger.Level.WARNING,
			"Could not inspect or clean cache entry " + path.getFileName() + " (" +
				error.getClass().getSimpleName() + ").");
	}
}
