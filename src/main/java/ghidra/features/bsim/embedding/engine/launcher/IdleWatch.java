package ghidra.features.bsim.embedding.engine.launcher;

import java.time.Duration;
import java.util.Optional;
import java.util.function.LongSupplier;

/** Tracks elapsed idle time and health outages for one child. */
public final class IdleWatch {
	public enum Decision { CONTINUE, STOP_IDLE }

	static final Duration HEALTH_FAILURE_WINDOW = Duration.ofSeconds(120);

	private final long idleNanos;
	private final long unhealthyNanos;
	private final LongSupplier nanoTime;
	private long lastActivity;
	private Metrics.Sample previous;
	private Long healthFailureSince;
	private Long metricsMissingSince;
	private boolean previousPollHadMetrics;

	public IdleWatch(Duration idle, LongSupplier nanoTime) {
		this(idle, HEALTH_FAILURE_WINDOW, nanoTime);
	}

	IdleWatch(Duration idle, Duration unhealthy, LongSupplier nanoTime) {
		this.idleNanos = idle.toNanos();
		this.unhealthyNanos = unhealthy.toNanos();
		this.nanoTime = nanoTime;
	}

	public Decision observe(Optional<Metrics.Sample> sample, boolean healthy) {
		long now = nanoTime.getAsLong();
		if (healthy && healthFailureSince != null) {
			lastActivity = now;
		}
		if (healthy) {
			healthFailureSince = null;
		}
		else if (healthFailureSince == null) {
			healthFailureSince = now;
		}
		if (sample.isEmpty()) {
			previousPollHadMetrics = false;
			// Time spent with pending work cannot contribute to a later idle warning.
			if (!healthy || (previous != null && busy(previous))) {
				metricsMissingSince = null;
			}
			else if (metricsMissingSince == null) {
				metricsMissingSince = now;
			}
			return Decision.CONTINUE;
		}
		Metrics.Sample current = sample.get();
		boolean active = busy(current) || (previous != null &&
			(current.promptTokens() != previous.promptTokens() || current.decodes() != previous.decodes()));
		if (previous == null || busy(previous) || active) {
			lastActivity = now;
		}
		previous = current;
		boolean confirmedMetrics = previousPollHadMetrics;
		previousPollHadMetrics = true;
		if (active || confirmedMetrics || !healthy) {
			metricsMissingSince = null;
		}
		return healthy && confirmedMetrics && !active && now - lastActivity >= idleNanos
				? Decision.STOP_IDLE : Decision.CONTINUE;
	}

	boolean idleStopUnavailable() {
		return metricsMissingSince != null && nanoTime.getAsLong() - metricsMissingSince >= idleNanos;
	}

	boolean unresponsive() {
		return healthFailureSince != null && nanoTime.getAsLong() - healthFailureSince >= unhealthyNanos;
	}

	private static boolean busy(Metrics.Sample sample) {
		return sample.processing() > 0 || sample.deferred() > 0;
	}
}
