package ghidra.features.bsim.embedding.engine;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardOpenOption.CREATE;
import static java.nio.file.StandardOpenOption.CREATE_NEW;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.EOFException;
import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

import com.sun.security.auth.module.UnixSystem;

/** Resolves the pinned engine build and model from a folder, cache or approved download. */
public final class EngineFiles {
	private static final String MARKER = "verified-from.properties";
	// A false entry reserves the root until the sweep completes or is cancelled.
	private static final Map<Path, Boolean> CACHE_SWEEPS = new ConcurrentHashMap<>();
	private static final Map<Path, AcquisitionMutex> ACQUISITION_MUTEXES = new ConcurrentHashMap<>();
	private final EngineSettings settings;
	private final EngineCache cache;
	private final EngineManifest manifest;
	private final Downloader downloader;
	private volatile boolean sweepComplete;

	public EngineFiles(EngineSettings settings, EngineCache cache, EngineManifest manifest,
			HttpClient client) {
		this.settings = settings;
		this.cache = cache;
		this.manifest = manifest;
		this.downloader = new Downloader(client, settings.baseUrl(), cache.downloads());
	}

	/** Lists the files that need downloading so one confirmation can cover an entire start. */
	public List<ManifestFile> missing(EngineBuild build, String quant) throws IOException {
		return missing(build, quant, () -> false);
	}

	/** Keep startup and cleanup in the same lock order across client JVMs. */
	<T, E extends Exception> T withStartArtifacts(String quant, BooleanSupplier cancelled,
			Acquisition<T, E> operation) throws IOException, E {
		Path model = cachePath(model(quant), true);
		return locked(versionFolder(), cancelled, () -> locked(model, cancelled, operation));
	}

	/** Holds the applicable acquisition locks until foreground startup finishes. */
	<T, E extends Exception> T withServeArtifacts(EngineBuild build, String quant, Path serverOverride,
			Path modelOverride, boolean folderOnly, DownloadConsent consent, ProgressListener progress,
			BooleanSupplier cancelled, ServeUse<T, E> use) throws IOException, E {
		return withServeArtifacts(build, quant, serverOverride, modelOverride, folderOnly, null,
			consent, progress, cancelled, use);
	}

	<T, E extends Exception> T withServeArtifacts(EngineBuild build, String quant, Path serverOverride,
			Path modelOverride, boolean folderOnly, CacheAncestry kitAncestry, DownloadConsent consent,
			ProgressListener progress, BooleanSupplier cancelled, ServeUse<T, E> use) throws IOException, E {
		boolean requirePrivateInstall = kitAncestry != null;
		Downloader.checkCancelled(cancelled);
		boolean windows = build.os().equals("windows");
		validateOverride(serverOverride, "--llama-server", windows);
		validateOverride(modelOverride, "--model", false);
		if (serverOverride != null && modelOverride != null) {
			return use.run(new ServeArtifacts(serverOverride, modelOverride, List.of()));
		}

		List<ManifestFile> archives = serverOverride == null ? archives(build) : List.of();
		Path engine = serverOverride == null ? engineDir(build) : null;
		ManifestFile model = modelOverride == null ? model(quant) : null;
		Path modelTarget = model == null ? null : cachePath(model, true);
		String artifact = archives.isEmpty() ? model.name() : archives.getFirst().name();
		var approval = new Approval(consent, cancelled);
		long serviceUid = requirePrivateInstall ? kitServiceUid() : -1;
		Acquisition<T, E> prepareAndUse = () -> {
			if (requirePrivateInstall && !Files.notExists(engine, NOFOLLOW_LINKS)) {
				checkPrivateInstall(engine, serviceUid, cancelled);
			}
			Prepared prepared;
			try {
				prepared = prepareLocked(build, engine, archives, model, folderOnly, approval,
					progress, cancelled);
			}
			catch (ApprovalRequired e) {
				throw e;
			}
			catch (IOException e) {
				throw preparationFailure(artifact, e);
			}
			if (requirePrivateInstall) {
				checkPrivateInstall(engine, serviceUid, cancelled);
			}
			Path server = serverOverride == null ?
				prepared.folder().resolve(executable(build)) : serverOverride;
			List<Path> parts = serverOverride == null ? partFolders(build) : List.of();
			Downloader.checkCancelled(cancelled);
			Path launchModel = modelOverride == null ? prepared.model().pathForLaunch() : modelOverride;
			validateOverride(serverOverride, "--llama-server", windows);
			validateOverride(modelOverride, "--model", false);
			return use.run(new ServeArtifacts(server, launchModel, parts));
		};
		Acquisition<T, E> withEngine = engine == null ? prepareAndUse :
			() -> locked(engine, cancelled, prepareAndUse);
		Acquisition<T, E> withModel = modelTarget == null ? withEngine :
			() -> locked(modelTarget, cancelled, withEngine);
		return approval.run(() -> {
			if (requirePrivateInstall) {
				Path root = cache.root();
				Files.createDirectories(root);
				kitAncestry.check(root, serviceUid);
				checkPrivateCacheEntry(root, serviceUid, true);
				for (Path dir : List.of(root.resolve("engine"), versionFolder())) {
					if (!Files.notExists(dir, NOFOLLOW_LINKS)) {
						checkPrivateCacheEntry(dir, serviceUid, true);
					}
				}
			}
			sweepCache(cancelled);
			return engine == null ? withModel.run() : locked(versionFolder(), cancelled, withModel);
		});
	}

	static Path resolveKitCache(Path cache, CacheAncestry ancestry) throws IOException {
		cache = cache.toAbsolutePath().normalize();
		if (Files.isSymbolicLink(cache)) {
			throw new IOException("The CUDA kit cache must be a directory without a final symbolic link.");
		}
		Path existing = cache;
		while (Files.notExists(existing, NOFOLLOW_LINKS)) {
			existing = existing.getParent();
		}
		Path physical = existing.toRealPath().resolve(existing.relativize(cache));
		String path = physical.toString();
		if (path.indexOf(':') >= 0 || path.indexOf(';') >= 0) {
			throw new IOException("The CUDA kit cache path must not contain colons or semicolons.");
		}
		ancestry.check(physical, kitServiceUid());
		return physical;
	}

	private static long kitServiceUid() throws IOException {
		if (!System.getProperty("os.name").startsWith("Linux")) {
			// The integration fixtures also exercise the Linux kit policy on macOS.
			return new UnixSystem().getUid();
		}
		// UnixSystem reports the real UID. Linux lists the effective UID second.
		try (var status = Files.newBufferedReader(Path.of("/proc/self/status"))) {
			for (String line; (line = status.readLine()) != null;) {
				if (line.startsWith("Uid:")) {
					String[] ids = line.substring(4).strip().split("\\s+");
					if (ids.length == 4) {
						return Long.parseUnsignedLong(ids[1]);
					}
					break;
				}
			}
		}
		catch (IOException | NumberFormatException e) {
			throw new IOException("Could not determine the CUDA kit service UID.", e);
		}
		throw new IOException("Could not determine the CUDA kit service UID.");
	}

	@FunctionalInterface
	interface CacheAncestry {
		void check(Path cache, long serviceUid) throws IOException;
	}

	@FunctionalInterface
	interface CacheAncestorLookup {
		Map<String, Object> read(Path path) throws IOException;
	}

	static void checkCacheAncestors(Path cache, long serviceUid) throws IOException {
		checkCacheAncestors(cache, serviceUid, path ->
			Files.readAttributes(path, "unix:mode,uid,isDirectory", NOFOLLOW_LINKS));
	}

	static void checkCacheAncestors(Path cache, long serviceUid, CacheAncestorLookup lookup)
			throws IOException {
		Path parent = cache.getRoot();
		for (Path entry : cache) {
			Path child = parent.resolve(entry);
			var attrs = lookup.read(parent);
			if (!(boolean) attrs.get("isDirectory")) {
				throw new IOException("A CUDA kit cache ancestor must be a directory without symbolic links.");
			}
			long owner = Integer.toUnsignedLong((int) attrs.get("uid"));
			if (owner != 0 && owner != serviceUid) {
				throw new IOException("A CUDA kit cache ancestor must be owned by root or the service UID.");
			}
			int mode = (int) attrs.get("mode");
			if ((mode & 0022) != 0) {
				if ((mode & 01000) == 0) {
					throw new IOException("A writable CUDA kit cache ancestor must be sticky.");
				}
				// A sticky directory's owner and each entry's owner can still rename that entry.
				if (!Files.notExists(child, NOFOLLOW_LINKS)) {
					long childOwner = Integer.toUnsignedLong((int) Files.getAttribute(child, "unix:uid",
						NOFOLLOW_LINKS));
					if (childOwner != 0 && childOwner != serviceUid) {
						throw new IOException("An entry under a writable CUDA kit cache ancestor " +
							"must be owned by root or the service UID.");
					}
				}
			}
			if (Files.notExists(child, NOFOLLOW_LINKS)) {
				return;
			}
			parent = child;
		}
	}

	private static void checkPrivateInstall(Path engine, long serviceUid, BooleanSupplier cancelled)
			throws IOException {
		checkPrivateCacheEntry(engine, serviceUid, true);
		Path physicalEngine = engine.toRealPath();
		Files.walkFileTree(engine, new SimpleFileVisitor<>() {
			@Override
			public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
				Downloader.checkCancelled(cancelled);
				checkPrivateCacheEntry(dir, serviceUid, true);
				return FileVisitResult.CONTINUE;
			}

			@Override
			public FileVisitResult visitFile(Path path, BasicFileAttributes attrs) throws IOException {
				Downloader.checkCancelled(cancelled);
				checkPrivateCacheEntry(path, serviceUid, false);
				if (attrs.isSymbolicLink() && !path.toRealPath().startsWith(physicalEngine)) {
					throw new IOException("A CUDA kit installation link points outside the installation.");
				}
				return FileVisitResult.CONTINUE;
			}
		});
	}

	private static void checkPrivateCacheEntry(Path path, long serviceUid, boolean directory)
			throws IOException {
		var attrs = Files.readAttributes(path, "unix:uid,mode,isDirectory,isRegularFile,isSymbolicLink",
			NOFOLLOW_LINKS);
		boolean link = (boolean) attrs.get("isSymbolicLink");
		boolean validType = (boolean) attrs.get("isDirectory") ||
			(!directory && ((boolean) attrs.get("isRegularFile") || link));
		if (!validType || Integer.toUnsignedLong((int) attrs.get("uid")) != serviceUid ||
			(!link && ((int) attrs.get("mode") & 0022) != 0)) {
			throw new IOException("The CUDA kit cache must be owned by the service UID and cannot be " +
				"group or other writable. Use a fresh private cache.");
		}
	}

	private static void validateOverride(Path path, String option, boolean windowsServer)
			throws IOException {
		if (path == null) {
			return;
		}
		if (!Files.isRegularFile(path) || !Files.isReadable(path)) {
			throw new IOException(option + " must point to a readable regular file.");
		}
		if (option.equals("--llama-server") && (windowsServer ?
				!path.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".exe") :
				!Files.isExecutable(path))) {
			throw new IOException(option + (windowsServer ?
				" must point to an .exe file." : " must point to an executable file."));
		}
	}

	List<ManifestFile> missing(EngineBuild build, String quant, BooleanSupplier cancelled) throws IOException {
		Downloader.checkCancelled(cancelled);
		List<ManifestFile> archives = archives(build);
		Path engine = engineDir(build);
		String executable = executable(build);
		List<ManifestFile> missing = new ArrayList<>();
		if (readInstall(engine, archives, executable).isEmpty()) {
			missing.addAll(missing(resolveArchives(archives, null, false, cancelled)));
		}
		ManifestFile model = model(quant);
		boolean modelMissing = resolve(model, null, cancelled).missing();
		// Installation is published before its archives are removed. Reconcile a scan
		// that saw the old install state and the new archive state without taking locks.
		if (!missing.isEmpty() && readInstall(engine, archives, executable).isPresent()) {
			missing.clear();
		}
		if (modelMissing && resolve(model, null, cancelled).missing()) {
			missing.add(model);
		}
		return List.copyOf(missing);
	}

	public Path engineFolder(EngineBuild build, DownloadConsent consent, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		var approval = new Approval(consent, cancelled);
		return approval.run(() -> prepare(build, null, approval, progress, cancelled)).folder();
	}

	/** Runs under both artifact locks, inside the caller's approval loop. */
	Prepared prepareForStart(EngineConfig config, Approval approval, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		return prepare(config.build(), config.model(), approval, progress, cancelled);
	}

	boolean isCurrent(EngineConfig config, Prepared prepared) {
		try {
			ManifestFile model = config.model();
			Path configured = configuredPath(model);
			boolean usingConfigured = configured != null && !Files.notExists(configured, NOFOLLOW_LINKS);
			Path selected = usingConfigured ? configured : cachePath(model, true);
			EngineBuild build = config.build();
			return (usingConfigured || Files.isRegularFile(selected, NOFOLLOW_LINKS)) &&
				selected.equals(prepared.model().path()) && prepared.model().isCurrent() &&
				readInstall(engineDir(build), archives(build), executable(build))
					.filter(install -> prepared.folder().equals(install.executable().getParent()))
					.isPresent();
		}
		catch (IOException e) {
			EngineLog.debug(EngineFiles.class, "Could not recheck the prepared built-in engine artifacts.", e);
			return false;
		}
	}

	private Prepared prepare(EngineBuild build, ManifestFile model, Approval approval,
			ProgressListener progress, BooleanSupplier cancelled) throws IOException {
		List<ManifestFile> archives = archives(build);
		String artifact = archives.getFirst().name();
		try {
			Path engine = engineDir(build);
			sweepCache(cancelled);
			return locked(versionFolder(), cancelled, () -> locked(engine, cancelled, () ->
				prepareLocked(build, engine, archives, model, false, approval, progress, cancelled)));
		}
		catch (ApprovalRequired e) {
			throw e;
		}
		catch (IOException e) {
			throw preparationFailure(artifact, e);
		}
	}

	private Prepared prepareLocked(EngineBuild build, Path engine, List<ManifestFile> archives,
			ManifestFile model, boolean folderOnly, Approval approval, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		String executable = executable(build);
		try (var snapshots = engine == null ? null : new LocalSnapshots(engine)) {
			Optional<Install> stored = engine == null ? Optional.empty() :
				readInstall(engine, archives, executable);
			List<Candidate> sources = stored.isPresent() && !folderOnly ? List.of() :
				resolveArchives(archives, stored.isPresent() ? null : snapshots, folderOnly, cancelled);
			Candidate modelSource = model == null ? null :
				resolve(model, null, approval.verifiedModel, folderOnly, cancelled);
			var needed = new ArrayList<>(missing(sources));
			if (modelSource != null) {
				approval.verifiedModel = modelSource.missing() ? null : modelSource;
				if (modelSource.missing()) {
					needed.add(model);
				}
			}
			String artifact = archives.isEmpty() ? model.name() : archives.getFirst().name();
			approval.require(artifact, needed);
			VerifiedModel verified = modelSource == null ? null :
				acquireModel(modelSource, progress, cancelled);
			if (engine == null) {
				return new Prepared(null, verified);
			}
			if (stored.isPresent()) {
				return new Prepared(stored.get().executable().getParent(), verified);
			}
			Path folder = acquireEngine(build, engine, executable, archives, sources,
				snapshots, progress, cancelled);
			return new Prepared(folder, verified);
		}
	}

	public Path modelPath(String quant, DownloadConsent consent, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		ManifestFile model = model(quant);
		var approval = new Approval(consent, cancelled);
		return approval.run(() -> {
			try {
				sweepCache(cancelled);
				return locked(cachePath(model, true), cancelled, () -> {
					Candidate source = resolve(model, null, cancelled);
					if (source.missing()) {
						approval.require(model.name(), List.of(model));
					}
					return acquireModel(source, progress, cancelled).path();
				});
			}
			catch (ApprovalRequired e) {
				throw e;
			}
			catch (IOException e) {
				throw preparationFailure(model.name(), e);
			}
		});
	}

	private static IOException preparationFailure(String artifact, IOException cause) {
		return new IOException("Could not prepare " + artifact + ": " +
			Objects.toString(cause.getMessage(), cause.getClass().getSimpleName()), cause);
	}

	/** Returns the Linux runtime part folders in the order to prepend to LD_LIBRARY_PATH. */
	public List<Path> partFolders(EngineBuild build) throws IOException {
		if (!build.os().equals("linux")) {
			return List.of();
		}
		List<ManifestFile> archives = archives(build);
		return readInstall(engineDir(build), archives, executable(build))
			.orElseThrow(() -> new IOException("No verified installation for " + archives.getFirst().name()))
			.partFolders();
	}

	private void sweepCache(BooleanSupplier cancelled) {
		Downloader.checkCancelled(cancelled);
		if (!sweepComplete) {
			sweep(() -> sweepCacheRoot(cancelled));
		}
	}

	private void sweepCacheRoot(BooleanSupplier cancelled) throws IOException {
		Path root;
		try {
			root = cache.root().toRealPath();
		}
		catch (NoSuchFileException e) {
			return;
		}
		Boolean previous = CACHE_SWEEPS.putIfAbsent(root, false);
		if (previous != null) {
			if (previous) {
				sweepComplete = true;
			}
			return;
		}
		try {
			sweepArtifacts(cancelled);
			sweep(() -> sweepRunFolders(cancelled));
			Downloader.checkCancelled(cancelled);
			CACHE_SWEEPS.put(root, true);
			sweepComplete = true;
		}
		finally {
			CACHE_SWEEPS.remove(root, false);
		}
	}

	private void sweepArtifacts(BooleanSupplier cancelled) {
		for (ManifestFile file : manifest.files()) {
			Downloader.checkCancelled(cancelled);
			sweep(() -> downloader.cleanScratch(file, cachePath(file, file.kind() == ManifestFile.Kind.MODEL),
				cache.root(), cancelled));
			if (file.kind() == ManifestFile.Kind.SERVER) {
				sweep(() -> {
					EngineBuild build = new EngineBuild(file.os(), file.arch(), file.variant(),
						EngineBuild.Accelerator.CPU);
					Path engine = engineDir(build);
					if (Files.isDirectory(engine.getParent()) &&
						engine.getParent().toRealPath().startsWith(cache.root().toRealPath())) {
						tryLocked(engine, cancelled, () -> {
							cleanStaleInstalls(engine, cancelled);
							return engine;
						});
					}
				});
			}
		}
	}

	private void sweepRunFolders(BooleanSupplier cancelled) throws IOException {
		Path runRoot = cache.root().resolve("run");
		if (!Files.isDirectory(runRoot, NOFOLLOW_LINKS) ||
			!runRoot.toRealPath().startsWith(cache.root().toRealPath())) {
			return;
		}
		try (var runs = Files.newDirectoryStream(runRoot)) {
			for (Path dir : runs) {
				Downloader.checkCancelled(cancelled);
				if (Archives.validComponent(dir.getFileName().toString()) &&
					Files.isDirectory(dir, NOFOLLOW_LINKS)) {
					sweep(() -> StartLock.sweepAbandoned(dir, Clock.systemUTC()));
				}
			}
		}
	}

	private static void sweep(CacheSweep operation) {
		try {
			operation.run();
		}
		catch (CancellationException e) {
			throw e;
		}
		catch (IOException | RuntimeException e) {
			EngineLog.warn(EngineFiles.class, "Could not clean some abandoned built-in engine cache files (" +
				e.getClass().getSimpleName() + ").", null);
		}
	}

	@FunctionalInterface
	private interface CacheSweep {
		void run() throws IOException;
	}

	private void cleanStaleInstalls(Path engine, BooleanSupplier cancelled) throws IOException {
		Path parent = engine.getParent();
		if (!parent.toRealPath().startsWith(cache.root().toRealPath())) {
			return;
		}
		String buildName = engine.getFileName().toString();
		Pattern extraction = Pattern.compile(Pattern.quote(buildName) +
			"\\.[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.tmp");
		Pattern snapshot = Pattern.compile(Pattern.quote(snapshotPrefix(buildName)) + "[0-9]+");
		Instant cutoff = Instant.now().minus(Duration.ofDays(1));
		try (var children = Files.list(parent)) {
			for (Path child : children.toList()) {
				Downloader.checkCancelled(cancelled);
				String name = child.getFileName().toString();
				if (!Files.isDirectory(child, NOFOLLOW_LINKS)) {
					continue;
				}
				// Older installations used a shared namespace without a build-specific lock.
				boolean oldSnapshot = name.matches("\\.archives-[0-9]+") &&
					Files.getLastModifiedTime(child, NOFOLLOW_LINKS).toInstant().isBefore(cutoff);
				if (extraction.matcher(name).matches() || snapshot.matcher(name).matches() ||
					oldSnapshot) {
					deleteTree(child);
				}
			}
		}
	}

	private static String snapshotPrefix(String buildName) {
		return ".archives-" + buildName + ".";
	}

	private Path acquireEngine(EngineBuild build, Path engine, String executable,
			List<ManifestFile> archives, List<Candidate> sources, LocalSnapshots snapshots,
			ProgressListener progress, BooleanSupplier cancelled) throws IOException {
		var downloaded = new ArrayList<ManifestFile>();
		try {
			for (Candidate source : sources) {
				if (source.missing()) {
					ManifestFile file = source.file();
					downloader.downloadArchive(file, snapshots.path(file), progress, cancelled);
					downloaded.add(file);
				}
			}
			progress.unpacking();
			return install(build, engine, executable, archives, sources, snapshots, cancelled);
		}
		catch (IOException | RuntimeException failure) {
			boolean interrupted = Thread.interrupted();
			try {
				for (ManifestFile file : downloaded) {
					try {
						downloader.retainArchive(file, snapshots.path(file));
					}
					catch (IOException | RuntimeException e) {
						failure.addSuppressed(e);
					}
				}
			}
			finally {
				if (interrupted) {
					Thread.currentThread().interrupt();
				}
			}
			throw failure;
		}
	}

	private Path install(EngineBuild build, Path engine, String executable,
			List<ManifestFile> archives, List<Candidate> sources, LocalSnapshots snapshots,
			BooleanSupplier cancelled) throws IOException {
		Path temporary = engine.resolveSibling(engine.getFileName() + "." + UUID.randomUUID() + ".tmp");
		try {
			Install prepared = unpack(build, temporary, executable, archives, snapshots, cancelled);
			Downloader.checkCancelled(cancelled);
			deleteTree(engine);
			Files.move(temporary, engine, ATOMIC_MOVE);
			for (Candidate source : sources) {
				Path cached = cachePath(source.file(), false);
				if (source.path().equals(cached)) {
					Files.deleteIfExists(cached);
				}
			}
			return engine.resolve(temporary.relativize(prepared.executable())).getParent();
		}
		catch (IOException | RuntimeException e) {
			try {
				deleteTree(temporary);
			}
			catch (IOException cleanup) {
				e.addSuppressed(cleanup);
			}
			throw e;
		}
	}

	private Install unpack(EngineBuild build, Path temporary, String executable,
			List<ManifestFile> archives, LocalSnapshots snapshots, BooleanSupplier cancelled)
			throws IOException {
		// Validate and extract the same verified snapshots, regardless of their source.
		List<Archives.Source> inputs = new ArrayList<>();
		for (ManifestFile file : archives) {
			inputs.add(new Archives.Source(snapshots.path(file), file.format(), file.size()));
		}
		Archives.Layout layout = Archives.validate(inputs, cancelled);
		List<String> executables = layout.executablePaths(executable);
		if (executables.size() != 1) {
			throw new IOException(archives.getFirst().name() + " must contain exactly one " +
				executable);
		}
		layout.extract(temporary, cancelled);
		Path server = temporary.resolve(executables.getFirst());
		if (Files.getFileAttributeView(server, PosixFileAttributeView.class) != null) {
			var permissions = Files.getPosixFilePermissions(server);
			permissions.add(PosixFilePermission.OWNER_EXECUTE);
			Files.setPosixFilePermissions(server, permissions);
		}
		List<String> parts = build.os().equals("linux") ? layout.partFolders() : List.of();
		writeMarker(temporary, archives, executables.getFirst(), parts);
		return new Install(server, parts.stream().map(temporary::resolve).toList());
	}

	private static void writeMarker(Path temporary, List<ManifestFile> archives, String executable,
			List<String> parts) throws IOException {
		Properties marker = new Properties();
		for (int i = 0; i < archives.size(); i++) {
			ManifestFile file = archives.get(i);
			marker.setProperty("archive." + i + ".name", file.name());
			marker.setProperty("archive." + i + ".sha256", file.sha256());
		}
		marker.setProperty("executable", executable);
		marker.setProperty("parts", String.join("/", parts.stream()
			.map(folder -> folder.isEmpty() ? "." : folder).toList()));
		try (var output = Files.newOutputStream(temporary.resolve(MARKER), CREATE_NEW, WRITE)) {
			marker.store(output, null);
		}
	}

	private static Optional<Install> readInstall(Path engine, List<ManifestFile> archives,
			String executable) throws IOException {
		Path markerPath = engine.resolve(MARKER);
		if (!Files.isDirectory(engine, NOFOLLOW_LINKS) ||
			!Files.isRegularFile(markerPath, NOFOLLOW_LINKS)) {
			return Optional.empty();
		}
		Properties marker = new Properties();
		try (var input = Files.newInputStream(markerPath)) {
			marker.load(input);
		}
		catch (NoSuchFileException | IllegalArgumentException e) {
			return Optional.empty();
		}
		for (int i = 0; i < archives.size(); i++) {
			ManifestFile file = archives.get(i);
			if (!file.name().equals(marker.getProperty("archive." + i + ".name")) ||
				!file.sha256().equals(marker.getProperty("archive." + i + ".sha256"))) {
				return Optional.empty();
			}
		}
		if (marker.containsKey("archive." + archives.size() + ".name")) {
			return Optional.empty();
		}
		String relative = marker.getProperty("executable", "");
		if (!Archives.validPath(relative)) {
			return Optional.empty();
		}
		Path server = engine.resolve(relative);
		try {
			if (!server.getFileName().toString().equals(executable) ||
				!Files.isRegularFile(server) || !server.toRealPath().startsWith(engine.toRealPath()) ||
				(!executable.endsWith(".exe") && !Files.isExecutable(server))) {
				return Optional.empty();
			}
		}
		catch (NoSuchFileException e) {
			return Optional.empty();
		}
		List<Path> folders = new ArrayList<>();
		String parts = marker.getProperty("parts", "");
		if (!parts.isEmpty()) {
			for (String folder : parts.split("/", -1)) {
				if (!folder.equals(".") && !Archives.validComponent(folder)) {
					return Optional.empty();
				}
				Path path = folder.equals(".") ? engine : engine.resolve(folder);
				if (!Files.isDirectory(path, NOFOLLOW_LINKS)) {
					return Optional.empty();
				}
				folders.add(path);
			}
		}
		return Optional.of(new Install(server, List.copyOf(folders)));
	}

	private List<Candidate> resolveArchives(List<ManifestFile> files, LocalSnapshots snapshots,
			boolean folderOnly, BooleanSupplier cancelled) throws IOException {
		var sources = new ArrayList<Candidate>();
		for (ManifestFile file : files) {
			sources.add(resolve(file, snapshots, null, folderOnly, cancelled));
		}
		return sources;
	}

	private Candidate resolve(ManifestFile file, LocalSnapshots snapshots, BooleanSupplier cancelled)
			throws IOException {
		return resolve(file, snapshots, null, false, cancelled);
	}

	private Candidate resolve(ManifestFile file, LocalSnapshots snapshots, Candidate previous,
			boolean folderOnly, BooleanSupplier cancelled) throws IOException {
		Downloader.checkCancelled(cancelled);
		if (!Archives.validComponent(file.name())) {
			throw new IOException("Invalid engine artifact file name: " + file.name());
		}
		try {
			Path local = configuredPath(file);
			if (local != null && !Files.notExists(local, NOFOLLOW_LINKS)) {
				BasicFileAttributes checked = verify(local, file, snapshots, previous, cancelled);
				if (checked == null) {
					throw new IOException("configured folder file has the wrong size or SHA-256");
				}
				return new Candidate(file, local, checked);
			}
			if (folderOnly) {
				throw new IOException("required file is missing from the configured folder");
			}
			Path cached = cachePath(file, file.kind() == ManifestFile.Kind.MODEL);
			BasicFileAttributes checked = Files.isRegularFile(cached, NOFOLLOW_LINKS) ?
				verify(cached, file, snapshots, previous, cancelled) : null;
			return new Candidate(file, cached, checked);
		}
		catch (IOException e) {
			throw new IOException(file.name() + ": " +
				Objects.toString(e.getMessage(), e.getClass().getSimpleName()), e);
		}
	}

	private Path configuredPath(ManifestFile file) {
		return settings.localFolder() == null ? null : settings.localFolder().resolve(file.name());
	}

	private static BasicFileAttributes verify(Path path, ManifestFile file, LocalSnapshots snapshots,
			Candidate previous, BooleanSupplier cancelled) throws IOException {
		try {
			// Approval.run retains the verification only for this preparation. Reuse it after
			// reacquiring the locks only when the file key, size and mtime still match.
			if (previous != null && file.equals(previous.file()) && path.equals(previous.path()) &&
					previous.checked().fileKey() != null &&
					Downloader.sameFile(previous.checked(),
						Files.readAttributes(path, BasicFileAttributes.class))) {
				return previous.checked();
			}
			return snapshots == null ? Downloader.verifiedAttributes(path, file, cancelled) :
				snapshots.copy(path, file, cancelled);
		}
		catch (NoSuchFileException e) {
			return null;
		}
	}

	private static List<ManifestFile> missing(List<Candidate> sources) {
		return sources.stream().filter(Candidate::missing).map(Candidate::file).toList();
	}

	private VerifiedModel acquireModel(Candidate source, ProgressListener progress,
			BooleanSupplier cancelled) throws IOException {
		BasicFileAttributes checked = source.missing() ?
			downloader.download(source.file(), source.path(), progress, cancelled) : source.checked();
		return new VerifiedModel(source.path(), checked);
	}

	static final class Approval {
		private final DownloadConsent consent;
		private final BooleanSupplier cancelled;
		private final Set<ManifestFile> approved = new HashSet<>();
		private Candidate verifiedModel;

		Approval(DownloadConsent consent, BooleanSupplier cancelled) {
			this.consent = consent;
			this.cancelled = cancelled;
		}

		/** Run lock acquisition inside operation so the prompt runs after all locks unwind. */
		<T, E extends Exception> T run(Acquisition<T, E> operation) throws IOException, E {
			try {
				return runWithApproval(operation);
			}
			finally {
				verifiedModel = null;
			}
		}

		private <T, E extends Exception> T runWithApproval(Acquisition<T, E> operation)
				throws IOException, E {
			while (true) {
				try {
					return operation.run();
				}
				catch (ApprovalRequired e) {
					try {
						if (e.getSuppressed().length != 0) {
							throw new IOException("Could not release engine preparation before download approval.", e);
						}
						approve(e.files, consent, cancelled);
					}
					catch (IOException failure) {
						throw preparationFailure(e.artifact, failure);
					}
					approved.addAll(e.files);
				}
			}
		}

		private void require(String artifact, List<ManifestFile> needed) throws ApprovalRequired {
			List<ManifestFile> additional = needed.stream()
				.filter(file -> !approved.contains(file)).toList();
			if (!additional.isEmpty()) {
				throw new ApprovalRequired(artifact, additional);
			}
		}
	}

	private static final class ApprovalRequired extends IOException {
		private final String artifact;
		private final List<ManifestFile> files;

		ApprovalRequired(String artifact, List<ManifestFile> files) {
			this.artifact = artifact;
			this.files = files;
		}
	}

	private static void approve(List<ManifestFile> needed, DownloadConsent consent,
			BooleanSupplier cancelled) throws IOException {
		long bytes = 0;
		try {
			for (ManifestFile file : needed) {
				bytes = Math.addExact(bytes, file.size());
			}
		}
		catch (ArithmeticException e) {
			throw new IOException("Total download size exceeds the supported range.", e);
		}
		Downloader.checkCancelled(cancelled);
		if (!consent.confirm(needed, bytes)) {
			throw approvalNeeded(needed, bytes);
		}
	}

	static IOException approvalNeeded(List<ManifestFile> files, long bytes) {
		return new IOException("Download approval needed for " +
			String.join(", ", files.stream().map(ManifestFile::name).toList()) + " (" + bytes +
			" bytes total). In headless mode, pass --allow-download or supply the files with " +
			"--engine-folder PATH. In Ghidra, use Configure Database or the configured folder.");
	}

	private Path engineDir(EngineBuild build) throws IOException {
		return versionFolder().resolve(build.id());
	}

	private Path versionFolder() throws IOException {
		return cache.root().resolve("engine").resolve(cacheComponent(manifest.llamaCppTag(), "llama.cpp tag"));
	}

	private Path cachePath(ManifestFile file, boolean model) throws IOException {
		return model ? cache.modelFile(cacheComponent(manifest.modelId(), "model ID"), file.name()) :
			cache.downloads().resolve(file.name());
	}

	private static String cacheComponent(String name, String label) throws IOException {
		if (!Archives.validComponent(name)) {
			throw new IOException("Cannot use " + label + " as a cache folder: " + name);
		}
		return name;
	}

	private List<ManifestFile> archives(EngineBuild build) throws IOException {
		ManifestFile server = manifest.server(build.os(), build.arch(), build.variant())
			.orElseThrow(() -> new IOException("No pinned server archive for " + build.id()));
		cacheComponent(build.id(), "build ID");
		List<ManifestFile> archives = new ArrayList<>();
		archives.add(server);
		archives.addAll(manifest.partsOf(server));
		return archives;
	}

	private ManifestFile model(String quant) throws IOException {
		ManifestFile model = manifest.modelFile(quant)
			.orElseThrow(() -> new IOException("No pinned model file for quant " + quant));
		cacheComponent(model.name(), "model file name");
		return model;
	}

	static String executable(EngineBuild build) {
		return build.os().equals("windows") ? "llama-server.exe" : "llama-server";
	}

	static <T, E extends Exception> T locked(Path target, BooleanSupplier cancelled,
			Acquisition<T, E> operation) throws IOException, E {
		return withLock(target, cancelled, operation, true, true);
	}

	static void tryLocked(Path target, BooleanSupplier cancelled, Acquisition<Path, IOException> operation)
			throws IOException {
		withLock(target, cancelled, operation, false, false);
	}

	static <T> T tryLockedCreating(Path target, Acquisition<T, IOException> operation) throws IOException {
		return withLock(target, () -> false, operation, false, true);
	}

	private static <T, E extends Exception> T withLock(Path target, BooleanSupplier cancelled,
			Acquisition<T, E> operation, boolean wait, boolean create) throws IOException, E {
		Downloader.checkCancelled(cancelled);
		Path parent = target.getParent();
		if (wait) {
			Files.createDirectories(parent);
		}
		else if (Files.notExists(parent)) {
			return null;
		}
		Path realParent = parent.toRealPath();
		if (!wait && create && !realParent.equals(parent.toAbsolutePath().normalize())) {
			throw new IOException("Cache lock parent is outside the expected directory.");
		}
		Path lockPath = realParent.resolve(target.getFileName() + ".acquire.lock");
		if (!create && Files.notExists(lockPath, NOFOLLOW_LINKS)) {
			return null;
		}
		AcquisitionMutex mutex = ACQUISITION_MUTEXES.compute(lockPath, (path, existing) -> {
			AcquisitionMutex entry = existing == null ? new AcquisitionMutex() : existing;
			entry.users++;
			return entry;
		});
		try {
			if (wait) {
				if (mutex.lock.isHeldByCurrentThread()) {
					// Startup already owns the OS lock used by this artifact helper.
					return operation.run();
				}
				awaitMutex(mutex.lock, cancelled);
			}
			else if (mutex.lock.isHeldByCurrentThread() || !mutex.lock.tryLock()) {
				return null;
			}
			try {
				// Keep the inode stable. Closing a second local channel could release an
				// OS lock held by this JVM on POSIX.
				try (FileChannel channel = create ? FileChannel.open(lockPath, CREATE, WRITE, NOFOLLOW_LINKS)
						: FileChannel.open(lockPath, WRITE, NOFOLLOW_LINKS);
					 FileLock lock = wait ? awaitLock(channel, cancelled) : channel.tryLock()) {
					Downloader.checkCancelled(cancelled);
					return lock == null ? null : operation.run();
				}
			}
			finally {
				mutex.lock.unlock();
			}
		}
		finally {
			ACQUISITION_MUTEXES.computeIfPresent(lockPath, (path, entry) ->
				--entry.users == 0 ? null : entry);
		}
	}

	private static final class AcquisitionMutex {
		private final ReentrantLock lock = new ReentrantLock();
		private int users;
	}

	private static void awaitMutex(ReentrantLock mutex, BooleanSupplier cancelled) {
		try {
			do {
				Downloader.checkCancelled(cancelled);
			} while (!mutex.tryLock(100, TimeUnit.MILLISECONDS));
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new CancellationException("Engine file acquisition interrupted.");
		}
	}

	private static FileLock awaitLock(FileChannel channel, BooleanSupplier cancelled)
			throws IOException {
		while (true) {
			Downloader.checkCancelled(cancelled);
			try {
				FileLock lock = channel.tryLock();
				if (lock != null) {
					return lock;
				}
			}
			catch (OverlappingFileLockException ignored) {
				// Another thread in this JVM holds the same OS lock.
			}
			try {
				Thread.sleep(100);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new CancellationException("Engine file acquisition interrupted.");
			}
		}
	}

	static void deleteTree(Path path) throws IOException {
		if (Files.notExists(path, NOFOLLOW_LINKS)) {
			return;
		}
		Files.walkFileTree(path, new SimpleFileVisitor<>() {
			@Override
			public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
				Files.delete(file);
				return FileVisitResult.CONTINUE;
			}

			@Override
			public FileVisitResult postVisitDirectory(Path dir, IOException error) throws IOException {
				if (error != null) {
					throw error;
				}
				Files.delete(dir);
				return FileVisitResult.CONTINUE;
			}
		});
	}

	@FunctionalInterface
	interface Acquisition<T, E extends Exception> {
		T run() throws IOException, E;
	}

	@FunctionalInterface
	interface ServeUse<T, E extends Exception> {
		T run(ServeArtifacts artifacts) throws IOException, E;
	}

	record ServeArtifacts(Path server, Path model, List<Path> partFolders) {}

	private record Candidate(ManifestFile file, Path path, BasicFileAttributes checked) {
		boolean missing() {
			return checked == null;
		}
	}

	record Prepared(Path folder, VerifiedModel model) {}

	record VerifiedModel(Path path, BasicFileAttributes checked) {
		boolean isCurrent() throws IOException {
			try {
				return Downloader.sameFile(checked, Files.readAttributes(path, BasicFileAttributes.class));
			}
			catch (NoSuchFileException e) {
				return false;
			}
		}

		Path pathForLaunch() throws IOException {
			if (isCurrent()) {
				return path;
			}
			throw new IOException("The pinned model changed before launch: " + path.getFileName());
		}
	}

	private record Install(Path executable, List<Path> partFolders) {}

	private static final class LocalSnapshots implements AutoCloseable {
		private final Path engine;
		private Path directory;

		LocalSnapshots(Path engine) {
			this.engine = engine;
		}

		Path path(ManifestFile file) throws IOException {
			if (directory == null) {
				directory = Files.createTempDirectory(engine.getParent(),
					snapshotPrefix(engine.getFileName().toString()));
			}
			return directory.resolve(file.name());
		}

		BasicFileAttributes copy(Path input, ManifestFile file, BooleanSupplier cancelled)
				throws IOException {
			var before = Files.readAttributes(input, BasicFileAttributes.class);
			if (!before.isRegularFile() || before.size() != file.size()) {
				return null;
			}
			Path copy = path(file);
			boolean matches;
			try (var source = Files.newInputStream(input);
				 var output = Files.newOutputStream(copy, CREATE_NEW, WRITE)) {
				matches = FileDigest.copy(source, file.size(), output, cancelled).equals(file.sha256()) &&
					source.read() == -1;
			}
			catch (EOFException e) {
				throw new IOException(file.name() + " changed while being copied", e);
			}
			if (!Downloader.sameFile(before, Files.readAttributes(input, BasicFileAttributes.class))) {
				throw new IOException(file.name() + " changed while being copied");
			}
			if (!matches) {
				Files.delete(copy);
				return null;
			}
			return before;
		}

		@Override
		public void close() throws IOException {
			if (directory != null) {
				deleteTree(directory);
			}
		}
	}
}
