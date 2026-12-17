package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;

/** Headless checks for the native harness's bounded geometry observation loop. */
class ConfigureDatabaseDialogSizerConvergenceTest {
	@Test
	void observesSuccessfulGeometryOnEdtAcrossAStableInterval() throws Exception {
		AtomicInteger samples = new AtomicInteger();
		ConfigureDatabaseDialogSizerNativeTest.awaitGeometry(Duration.ofSeconds(2), () -> {
			assertTrue(SwingUtilities.isEventDispatchThread());
			samples.incrementAndGet();
		});
		assertTrue(samples.get() > 1, "One matching sample is not convergence");
	}

	@Test
	void waitsForDelayedGeometryWithoutBlockingEdt() throws Exception {
		AtomicInteger width = new AtomicInteger(660);
		AtomicInteger failures = new AtomicInteger();
		ConfigureDatabaseDialogSizerNativeTest.awaitGeometry(Duration.ofSeconds(2), () -> {
			assertTrue(SwingUtilities.isEventDispatchThread());
			if (width.get() != 760) {
				failures.incrementAndGet();
				SwingUtilities.invokeLater(() -> width.set(760));
			}
			assertEquals(760, width.get(), "requested width");
		});
		assertEquals(1, failures.get());
		assertEquals(760, width.get());
	}

	@Test
	void aTransientMatchingSampleDoesNotFinishObservation() throws Exception {
		AtomicInteger samples = new AtomicInteger();
		AtomicBoolean delayedMismatchObserved = new AtomicBoolean();
		ConfigureDatabaseDialogSizerNativeTest.awaitGeometry(Duration.ofSeconds(2), () -> {
			int sample = samples.incrementAndGet();
			if (sample == 2) {
				delayedMismatchObserved.set(true);
				fail("late native configure mismatch");
			}
		});
		assertTrue(delayedMismatchObserved.get());
		assertTrue(samples.get() > 2);
	}

	@Test
	void timeoutReportsLastGeometryFailureInsteadOfPassing() {
		AtomicInteger samples = new AtomicInteger();
		String geometry = "requested width=760 actual width=660 root height=400 content height=300";
		AssertionError error = assertThrows(AssertionError.class, () ->
			ConfigureDatabaseDialogSizerNativeTest.awaitGeometry(Duration.ofMillis(30), () -> {
				samples.incrementAndGet();
				fail(geometry);
			}));
		assertTrue(error.getMessage().contains("did not converge"));
		assertNotNull(error.getCause());
		if ("No EDT geometry sample completed".equals(error.getCause().getMessage())) {
			// Even a started first sample may lose the race with the driver's deadline.
			// A second sample, however, proves the driver consumed the first failure.
			assertTrue(samples.get() <= 1, "Previously observed failures must retain their geometry cause");
		}
		else {
			assertTrue(samples.get() > 0, "Geometry diagnostics require an actual sample");
			assertEquals(geometry, error.getCause().getMessage());
		}
	}

	@Test
	void delayedFirstSampleTimesOutWithoutInventingGeometryAndCancelsQueuedWork() throws Exception {
		CountDownLatch entered = new CountDownLatch(1);
		CountDownLatch release = new CountDownLatch(1);
		CountDownLatch exited = new CountDownLatch(1);
		AtomicReference<Throwable> edtFailure = new AtomicReference<>();
		AtomicInteger samples = new AtomicInteger();
		SwingUtilities.invokeLater(() -> {
			entered.countDown();
			try {
				assertTrue(release.await(10, TimeUnit.SECONDS), "EDT release timed out");
			}
			catch (Throwable failure) {
				edtFailure.set(failure);
			}
			finally {
				exited.countDown();
			}
		});
		try {
			assertTrue(entered.await(10, TimeUnit.SECONDS), "EDT blocker did not start");
			AssertionError error = assertThrows(AssertionError.class, () ->
				ConfigureDatabaseDialogSizerNativeTest.awaitGeometry(Duration.ofMillis(30), () -> {
					samples.incrementAndGet();
					fail("geometry cannot be sampled while EDT is held");
				}));
			assertTrue(error.getMessage().contains("did not converge"));
			assertNotNull(error.getCause());
			assertEquals("No EDT geometry sample completed", error.getCause().getMessage());
			assertEquals(0, samples.get());
			// Exercise the exact timeout test under the schedule that exposed its incorrect premise.
			timeoutReportsLastGeometryFailureInsteadOfPassing();
		}
		finally {
			release.countDown();
			assertTrue(exited.await(10, TimeUnit.SECONDS), "EDT blocker did not exit");
		}
		FutureTask<Void> drained = new FutureTask<>(() -> null);
		SwingUtilities.invokeLater(drained);
		drained.get(10, TimeUnit.SECONDS);
		assertNull(edtFailure.get(), () -> "EDT blocker failed: " + edtFailure.get());
		assertEquals(0, samples.get(), "Timed-out queued sample must stay cancelled after EDT release");
	}
}
