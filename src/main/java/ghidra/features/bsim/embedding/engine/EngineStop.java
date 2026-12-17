package ghidra.features.bsim.embedding.engine;

import java.io.IOException;
import java.nio.file.NoSuchFileException;
import java.util.regex.Pattern;

import ghidra.features.bsim.embedding.engine.launcher.PortFile;
import ghidra.features.bsim.embedding.engine.launcher.StopDirectory;
import ghidra.features.bsim.embedding.engine.launcher.StopRequest;

/** Requests shutdown from the specific launcher selected by the user. */
public final class EngineStop {
	private static final Pattern CONFIG_KEY = Pattern.compile("[A-Za-z0-9_-][A-Za-z0-9._-]*");

	private EngineStop() {}

	public record Target(String configKey, String launcherToken) {
		public Target {
			if (configKey == null || !CONFIG_KEY.matcher(configKey).matches() ||
					launcherToken == null) {
				throw new IllegalArgumentException("Invalid engine stop target.");
			}
		}
	}

	public enum Result { REQUESTED, STALE }
	public enum Observation { WAITING, CONFIRMED, UNKNOWN }

	public static boolean supported(EngineCache cache) {
		return StopDirectory.supported(cache.root());
	}

	static Target targetFor(String configKey, PortFile.Record record) {
		return record.stopSupported() && CONFIG_KEY.matcher(configKey).matches()
			? new Target(configKey, record.launcherToken()) : null;
	}

	public static Result request(EngineCache cache, Target target) throws IOException {
		try (var directory = StopDirectory.open(cache.runDir(target.configKey()))) {
			return StartLock.requestPublishedStop(directory, target.launcherToken())
				? Result.REQUESTED : Result.STALE;
		}
		catch (NoSuchFileException e) {
			return Result.STALE;
		}
	}

	/** A released lock is insufficient evidence without the owner's matching completion record. */
	public static Observation observe(EngineCache cache, Target target) {
		if (Thread.currentThread().isInterrupted()) {
			return Observation.UNKNOWN;
		}
		try (var directory = StopDirectory.open(cache.runDir(target.configKey()))) {
			return switch (StopRequest.observe(directory, target.launcherToken())) {
				case WAITING -> Observation.WAITING;
				case CONFIRMED -> Observation.CONFIRMED;
				case UNKNOWN -> Observation.UNKNOWN;
			};
		}
		catch (IOException | SecurityException e) {
			return Observation.UNKNOWN;
		}
	}
}
