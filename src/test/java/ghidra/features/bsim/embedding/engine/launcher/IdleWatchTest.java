package ghidra.features.bsim.embedding.engine.launcher;

import static ghidra.features.bsim.embedding.engine.launcher.IdleWatch.Decision.*;
import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import java.util.Optional;

import org.junit.jupiter.api.Test;

class IdleWatchTest {
	private final AtomicLong nanos = new AtomicLong(-1);
	private final IdleWatch watch = new IdleWatch(Duration.ofSeconds(2), nanos::get);

	@Test
	void staysUpWhileCountersAdvance() {
		assertEquals(CONTINUE, sample(0, 0, 0, 0));
		advance(2);
		assertEquals(CONTINUE, sample(1, 0, 0, 0));
		advance(2);
		assertEquals(CONTINUE, sample(1, 1, 0, 0));
	}

	@Test
	void stopsAfterTheIdlePeriodWithoutRequests() {
		assertEquals(CONTINUE, sample(0, 0, 0, 0));
		advance(1);
		assertEquals(CONTINUE, sample(0, 0, 0, 0));
		advance(1);
		assertEquals(STOP_IDLE, sample(0, 0, 0, 0));
	}

	@Test
	void neverStopsWhileARequestIsProcessing() {
		sample(0, 0, 0, 0);
		advance(20);
		assertEquals(CONTINUE, sample(0, 0, 1, 0));
	}

	@Test
	void deferredRequestsCountAsActivity() {
		sample(0, 0, 0, 0);
		advance(20);
		assertEquals(CONTINUE, sample(0, 0, 0, 1));
	}

	@Test
	void missingMetricsDoNotStopTheServer() {
		advance(20);
		assertEquals(CONTINUE, watch.observe(Optional.empty(), true));
		assertEquals(CONTINUE, sample(0, 0, 0, 0));
		for (int i = 0; i < 4; i++) {
			advance(60);
			assertEquals(CONTINUE, watch.observe(Optional.empty(), true));
		}
	}

	@Test
	void reportsAnUnresponsiveServerWithoutStoppingIt() {
		assertEquals(CONTINUE, idleWithFailedHealth());
		advance(119);
		assertEquals(CONTINUE, idleWithFailedHealth());
		assertFalse(watch.unresponsive());
		advance(1);
		assertEquals(CONTINUE, idleWithFailedHealth());
		assertTrue(watch.unresponsive());
	}

	@Test
	void healthyResponseRestartsTheFailureWindow() {
		assertEquals(CONTINUE, idleWithFailedHealth());
		advance(119);
		assertEquals(CONTINUE, sample(0, 0, 0, 0));
		assertFalse(watch.unresponsive());
		assertEquals(CONTINUE, idleWithFailedHealth());
		advance(119);
		assertEquals(CONTINUE, idleWithFailedHealth());
	}

	@Test
	void missingMetricsStillAllowReportingUnresponsiveHealth() {
		assertEquals(CONTINUE, idleWithFailedHealth());
		advance(119);
		assertEquals(CONTINUE, watch.observe(Optional.empty(), false));
		advance(120);
		assertEquals(CONTINUE, watch.observe(Optional.empty(), false));
		assertTrue(watch.unresponsive());
	}

	@Test
	void busyMetricsNeverAllowStoppingAnUnresponsiveServer() {
		assertEquals(CONTINUE, idleWithFailedHealth());
		advance(119);
		var busy = Optional.of(new Metrics.Sample(0, 0, 0, 1));
		assertEquals(CONTINUE, watch.observe(busy, false));
		advance(120);
		assertEquals(CONTINUE, watch.observe(busy, false));
		assertEquals(CONTINUE, idleWithFailedHealth());
	}

	@Test
	void alternatingMissingMetricsDoNotResetTheIdleClockOrHideTheWarning() {
		sample(0, 0, 0, 0);
		advance(1);
		watch.observe(Optional.empty(), true);
		advance(1);
		assertEquals(CONTINUE, sample(0, 0, 0, 0));
		advance(1);
		assertEquals(CONTINUE, watch.observe(Optional.empty(), true));
		assertTrue(watch.idleStopUnavailable());
		assertEquals(CONTINUE, sample(0, 0, 0, 0));
		assertEquals(STOP_IDLE, sample(0, 0, 0, 0));
		assertFalse(watch.idleStopUnavailable());
	}

	@Test
	void lastBusySampleSuppressesTheWarningDuringSlowMetrics() {
		sample(0, 0, 1, 0);
		watch.observe(Optional.empty(), true);
		advance(10);
		assertEquals(CONTINUE, watch.observe(Optional.empty(), true));
		assertFalse(watch.idleStopUnavailable());
		assertEquals(CONTINUE, sample(0, 0, 0, 0));
		assertFalse(watch.idleStopUnavailable());
		watch.observe(Optional.empty(), true);
		advance(2);
		assertTrue(watch.idleStopUnavailable());
	}

	@Test
	void idleStopUnavailableRequiresAFullHealthyWindowWithoutMetrics() {
		assertEquals(CONTINUE, watch.observe(Optional.empty(), true));
		advance(1);
		assertFalse(watch.idleStopUnavailable());
		assertEquals(CONTINUE, watch.observe(Optional.empty(), false));
		advance(20);
		assertFalse(watch.idleStopUnavailable());
		assertEquals(CONTINUE, watch.observe(Optional.empty(), true));
		advance(2);
		assertEquals(CONTINUE, watch.observe(Optional.empty(), true));
		assertTrue(watch.idleStopUnavailable());
		assertEquals(CONTINUE, sample(0, 0, 1, 0));
		assertFalse(watch.idleStopUnavailable());
	}

	private IdleWatch.Decision idleWithFailedHealth() {
		return watch.observe(Optional.of(new Metrics.Sample(0, 0, 0, 0)), false);
	}

	private IdleWatch.Decision sample(double tokens, double decodes, double processing, double deferred) {
		return watch.observe(Optional.of(new Metrics.Sample(tokens, decodes, processing, deferred)), true);
	}

	private void advance(long seconds) {
		nanos.addAndGet(Duration.ofSeconds(seconds).toNanos());
	}
}
