package ghidra.features.bsim.embedding.engine;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

import ghidra.features.bsim.embedding.engine.launcher.AliveLock;
import ghidra.features.bsim.embedding.engine.launcher.EngineLauncher;
import ghidra.features.bsim.embedding.engine.launcher.PortFile;
import ghidra.features.bsim.embedding.engine.launcher.StopDirectory;

/** A status row contains display metadata only. */
public record EngineStatus(State state, String device, String modelFile, long rssBytes,
		String configKey, Path logFile) {
	public enum State { STOPPED, DOWNLOADING, UNPACKING, STARTING, RUNNING, UNHEALTHY, STOPPING, UNKNOWN }
	public enum StopUnavailable { OLDER_LAUNCHER, UNSUPPORTED_FILESYSTEM, UNVERIFIED_RUN_PATH }

	/** Advisory information displayed alongside a status row. */
	public record Display(EngineStatus status, String warning, EngineStop.Target stopTarget,
			StopUnavailable stopUnavailable) {
		public Display(EngineStatus status, String warning) {
			this(status, warning, null);
		}

		public Display(EngineStatus status, String warning, EngineStop.Target stopTarget) {
			this(status, warning, stopTarget, null);
		}
	}

	private static final Map<Download, EngineStatus> DOWNLOADS = new ConcurrentHashMap<>();

	/** Scans the configured cache with a bounded, credential-free loopback health check. */
	public static List<Display> scanForDisplay(EngineCache cache) throws IOException {
		return scanForDisplay(cache, uri -> {
			try {
				return BuiltinEngine.healthResponds(uri);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				return false;
			}
		});
	}

	/** Passes only a currently published loopback base URI to the health check. */
	public static List<EngineStatus> scan(EngineCache cache, Predicate<URI> healthy) throws IOException {
		return scanForDisplay(cache, healthy).stream().map(Display::status).toList();
	}

	static List<Display> scanForDisplay(EngineCache cache, Predicate<URI> healthy) throws IOException {
		Map<String, Display> statuses = new TreeMap<>();
		boolean secureStop = EngineStop.supported(cache);
		for (Path dir : runDirectories(cache)) {
			Display display;
			try {
				display = scanRun(dir, healthy, secureStop);
			}
			catch (IOException | SecurityException e) {
				display = new Display(new EngineStatus(State.UNKNOWN, null, null, 0,
					dir.getFileName().toString(), null),
					"Could not read engine status (" + e.getClass().getSimpleName() + ").");
			}
			if (display != null) {
				statuses.put(display.status().configKey(), display);
			}
		}
		Path root = cache.root().toAbsolutePath().normalize();
		DOWNLOADS.forEach((download, status) -> {
			if (download.root.equals(root)) {
				statuses.merge(status.configKey(), new Display(status, ""),
					(existing, active) -> switch (existing.status().state()) {
						case RUNNING, UNHEALTHY, STOPPING -> existing;
						default -> active;
					});
			}
		});
		return List.copyOf(statuses.values());
	}

	static List<Path> runDirectories(EngineCache cache) throws IOException {
		Path root = cache.root().resolve("run");
		if (!Files.isDirectory(root, NOFOLLOW_LINKS)) {
			return List.of();
		}
		try (var dirs = Files.list(root)) {
			return dirs.filter(dir -> Files.isDirectory(dir, NOFOLLOW_LINKS)).sorted().toList();
		}
	}

	private static Display scanRun(Path dir, Predicate<URI> healthy, boolean secureStop) throws IOException {
		Path port = dir.resolve(PortFile.FILE_NAME);
		var live = PortFile.readLive(port);
		if (live.isPresent()) {
			PortFile.Record record = live.get();
			URI uri = URI.create("http://127.0.0.1:" + record.port());
			if (PortFile.hasLiveGeneration(port, record.launcherToken())) {
				boolean responds = healthy.test(uri);
				Properties status = BuiltinEngine.readStatusProperties(dir);
				boolean matches = record.launcherToken().equals(
					status.getProperty(EngineLauncher.STATUS_LAUNCHER_TOKEN));
				if (PortFile.readLive(port).filter(record::equals).isPresent()) {
					var unavailable = stopUnavailable(dir, record, secureStop);
					var stopTarget = unavailable == null
						? EngineStop.targetFor(dir.getFileName().toString(), record) : null;
					if (unavailable == null && stopTarget == null) {
						unavailable = StopUnavailable.UNVERIFIED_RUN_PATH;
					}
					if (responds) {
						String warning = matches && flag(status, EngineLauncher.IDLE_STOP_UNAVAILABLE)
								? "Automatic idle stop is unavailable." : "";
						return new Display(row(dir, State.RUNNING, record, matches ? rssBytes(status) : 0),
							warning, stopTarget, unavailable);
					}
					String warning = matches && flag(status, EngineLauncher.UNRESPONSIVE)
							? "The engine is unresponsive. See the engine log for details." : "";
					return new Display(row(dir, State.UNHEALTHY, record, matches ? rssBytes(status) : 0),
						warning, stopTarget, unavailable);
				}
			}
		}

		// Shutdown withdraws the port first. Only the holder of the lifetime lock can
		// still report a stopping engine for that generation.
		Properties status = BuiltinEngine.readStatusProperties(dir);
		String token = status.getProperty(EngineLauncher.STATUS_LAUNCHER_TOKEN);
		if ("stopping".equals(status.getProperty("state")) && AliveLock.matchesLauncher(dir, token)) {
			return new Display(row(dir, State.STOPPING, null, rssBytes(status)), "");
		}

		var recorded = PortFile.read(port);
		if (StartLock.state(dir, Clock.systemUTC()) == StartLock.State.HELD && live.isEmpty()) {
			return new Display(row(dir, State.STARTING, recorded.orElse(null), 0), "");
		}
		EngineStatus stopped = row(dir, State.STOPPED, recorded.orElse(null), 0);
		if (recorded.isEmpty() && stopped.logFile() == null) {
			return null;
		}
		if (AliveLock.liveness(dir) != AliveLock.Liveness.ABSENT) {
			return new Display(row(dir, State.UNKNOWN, recorded.orElse(null), 0),
				"Could not verify the launcher generation.");
		}
		return new Display(stopped, "");
	}

	private static StopUnavailable stopUnavailable(Path dir, PortFile.Record record, boolean secureStop) {
		if (!secureStop) {
			return StopUnavailable.UNSUPPORTED_FILESYSTEM;
		}
		if (!record.stopSupported()) {
			return StopUnavailable.OLDER_LAUNCHER;
		}
		try (var directory = StopDirectory.open(dir)) {
			return null;
		}
		catch (IOException | SecurityException e) {
			return StopUnavailable.UNVERIFIED_RUN_PATH;
		}
	}

	private static boolean flag(Properties status, String key) {
		return Boolean.parseBoolean(status.getProperty(key));
	}

	private static EngineStatus row(Path dir, State state, PortFile.Record record, long rss) {
		Path log = dir.resolve("engine.log");
		if (!Files.isRegularFile(log, NOFOLLOW_LINKS)) {
			log = dir.resolve("launcher.log");
		}
		return new EngineStatus(state, record == null ? null : record.device(),
			record == null ? null : record.modelFile(), rss, dir.getFileName().toString(),
			Files.isRegularFile(log, NOFOLLOW_LINKS) ? log : null);
	}

	private static long rssBytes(Properties status) {
		try {
			return Math.max(0, Long.parseLong(status.getProperty("rssBytes", "0")));
		}
		catch (NumberFormatException e) {
			return 0;
		}
	}

	/** Registers actual local download progress for the lifetime of this acquisition. */
	static final class Download implements ProgressListener, AutoCloseable {
		private final Path root;
		private final EngineStatus status;
		private final ProgressListener delegate;

		Download(EngineCache cache, EngineConfig config, ProgressListener delegate) {
			root = cache.root().toAbsolutePath().normalize();
			status = new EngineStatus(State.DOWNLOADING, config.build().accelerator().name(),
				config.model().name(), 0, config.key(), null);
			this.delegate = delegate;
		}

		@Override
		public void progress(String fileName, long done, long total) {
			DOWNLOADS.put(this, status);
			delegate.progress(fileName, done, total);
		}

		@Override
		public void unpacking() {
			DOWNLOADS.put(this, new EngineStatus(State.UNPACKING, status.device(), status.modelFile(),
				0, status.configKey(), null));
			delegate.unpacking();
		}

		@Override
		public void starting() {
			delegate.starting();
		}

		@Override
		public void fingerprinting() {
			delegate.fingerprinting();
		}

		@Override
		public void launcherStarted(Process launcher, Path runDir) {
			delegate.launcherStarted(launcher, runDir);
		}

		@Override
		public boolean keepPartialDownloadOnCancel() {
			return delegate.keepPartialDownloadOnCancel();
		}

		@Override
		public void close() {
			DOWNLOADS.remove(this);
		}
	}
}
