package ghidra.features.bsim.embedding.engine;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

import ghidra.features.bsim.embedding.engine.launcher.PortFile;

/** A live local engine connection. The key is available only through its accessor. */
public record EngineEndpoint(URI baseUri, String key, String device, EngineConfig config,
		Path runDir, String launcherToken) {
	static final Duration UNAVAILABLE_RECHECK_DELAY = Duration.ofMillis(100);

	public String configKey() {
		return config.key();
	}

	/** Rechecks the launcher lock and generation without sending a request. */
	public boolean isLive() {
		return PortFile.hasLiveGeneration(runDir.resolve(PortFile.FILE_NAME), launcherToken);
	}

	BooleanSupplier livenessCheck() {
		return cacheUnavailable(this::isLive, System::nanoTime);
	}

	// Only a negative result is reusable. A crashed launcher can leave its port record behind.
	static BooleanSupplier cacheUnavailable(BooleanSupplier probe, LongSupplier nanoTime) {
		return new BooleanSupplier() {
			private long checkedAt;
			private boolean unavailable;

			@Override
			public synchronized boolean getAsBoolean() {
				long now = nanoTime.getAsLong();
				if (unavailable && now - checkedAt < UNAVAILABLE_RECHECK_DELAY.toNanos()) {
					return false;
				}
				unavailable = !probe.getAsBoolean();
				checkedAt = now;
				return !unavailable;
			}
		};
	}

	@Override
	public String toString() {
		return "EngineEndpoint[baseUri=" + baseUri + ", configKey=" + configKey() + "]";
	}
}
