package ghidra.features.bsim.embedding.identity;

import static ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.inputs;
import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;

import ghidra.features.bsim.embedding.DisconnectingHttpServer;
import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.Reply;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;

/**
 * {@link FingerprintChecker} against a fake server that answers each probe with a chosen vector,
 * and its per-session cache. The manifest is synthetic (seeded random unit vectors).
 */
class FingerprintCheckerTest {

	private static final int PROBES = 16;
	private static final int DIM = 64;
	private static final long MANIFEST_SEED = 17;
	private static final long OTHER_SEED = 99;
	private static final String KEY = "fp-s3cret-key";

	private FingerprintManifest manifest;

	@BeforeEach
	void setUp() throws Exception {
		FingerprintChecker.clearCacheForTests();
		manifest = FingerprintManifest.parse(SyntheticManifest.json(MANIFEST_SEED, PROBES, DIM,
			0.995));
	}

	@AfterEach
	void tearDown() {
		FingerprintChecker.clearCacheForTests();
	}

	@Test
	void manifestVectorsArePublished() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			FingerprintResult result = FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(Verdict.PUBLISHED, result.verdict());
			assertTrue(result.minCosine() >= 0.995, "min cosine " + result.minCosine());
			assertEquals(PROBES, result.serverVectors().length);
			assertTrue(result.detail().contains(SyntheticManifest.MODEL_ID), result.detail());
		}
	}

	@Test
	void perturbedVectorsAreDifferent() throws Exception {
		float[][] vectors = manifest.vectors();
		vectors[5] = rotated(vectors[5], 0.99, new Random(3));
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(vectors));
			FingerprintResult result = FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(Verdict.DIFFERENT, result.verdict());
			assertEquals(0.99, result.minCosine(), 1e-4);
		}
	}

	@Test
	void anotherModelIsDifferent() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(SyntheticManifest.vectors(OTHER_SEED, PROBES, DIM)));
			FingerprintResult result = FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(Verdict.DIFFERENT, result.verdict());
			assertTrue(result.minCosine() < 0.5, "min cosine " + result.minCosine());
			assertEquals(PROBES, result.serverVectors().length);
		}
	}

	@Test
	void otherDimensionIsDifferentModel() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(SyntheticManifest.vectors(OTHER_SEED, PROBES, 768)));
			// The provider is configured for the manifest's dimension: the probe ignores it.
			FingerprintResult result = FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(Verdict.DIFFERENT, result.verdict());
			assertTrue(Double.isNaN(result.minCosine()));
			assertEquals(768, result.serverVectors()[0].length);
			assertTrue(result.detail().contains("768"), result.detail());
		}
	}

	@Test
	void storedCustomVectorsGiveDatabaseCustom() throws Exception {
		float[][] custom = SyntheticManifest.vectors(OTHER_SEED, PROBES, DIM);
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(custom));
			FingerprintResult result =
				FingerprintChecker.check(provider(server), manifest, custom);
			assertEquals(Verdict.DATABASE_CUSTOM, result.verdict());
			assertTrue(result.minCosine() >= 0.995, "min cosine " + result.minCosine());

			// Custom vectors of another model: neither the manifest nor the database matches.
			float[][] unrelated = SyntheticManifest.vectors(OTHER_SEED + 1, PROBES, DIM);
			assertEquals(Verdict.DIFFERENT,
				FingerprintChecker.check(provider(server), manifest, unrelated).verdict());
		}
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			// The published model wins even when the database also holds custom vectors.
			server.vectorFor(answering(manifest.vectors()));
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.check(provider(server), manifest, custom).verdict());
		}
	}

	@Test
	void serverErrorIsCheckFailedNeverDifferent() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.embeddingsReply((auth, body) -> new Reply(503, "{\"error\":\"loading\"}"));
			FingerprintResult result = FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(Verdict.CHECK_FAILED, result.verdict());
			assertTrue(Double.isNaN(result.minCosine()));
			assertNull(result.serverVectors());
			assertTrue(result.detail().contains("503"), result.detail());
			assertTrue(result.detail().contains(server.address()), result.detail());
		}
		try (var endpoint = new DisconnectingHttpServer()) {
			FingerprintResult result = FingerprintChecker.check(
				new ModelServerEmbeddingProvider(endpoint.address(), "m", DIM, ServerAuth.none()),
				manifest, null);
			assertEquals(Verdict.CHECK_FAILED, result.verdict());
			assertFalse(result.detail().isBlank());
		}
	}

	@Test
	void probesAreSentTrimmedInOneBatch() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			FingerprintChecker.check(provider(server), manifest, null);
			List<JsonObject> requests = server.embeddingRequests();
			assertEquals(1, requests.size());
			assertEquals(manifest.probes(), inputs(requests.get(0)));

			List<String> spaced = manifest.probes()
					.stream()
					.map(p -> "\u00A0\n" + p + "\u3000\u2029 ")
					.toList();
			float[][] vectors = provider(server).embedProbeVectors(spaced);
			assertEquals(PROBES, vectors.length);
			assertEquals(2, server.embeddingRequests().size());
			assertEquals(manifest.probes(), inputs(server.embeddingRequests().get(1)));
		}
	}

	@Test
	void probeVectorsAreReturnedAsReceived() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			// Not unit length: the probe does not normalize.
			server.vectorFor(text -> new float[] { 3f, 4f });
			float[][] vectors = provider(server).embedProbeVectors(List.of("a", "b"));
			assertArrayEquals(new float[] { 3f, 4f }, vectors[0]);
			assertArrayEquals(new float[] { 3f, 4f }, vectors[1]);
		}
	}

	@Test
	void cacheAvoidsRepeatAndKeysOnServerModelAndKey() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			ModelServerEmbeddingProvider plain = provider(server);

			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.checkCached(plain, manifest, null).verdict());
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.checkCached(provider(server), manifest, null).verdict());
			assertEquals(1, server.embeddingRequests().size());

			// The verdict is recomputed per call: one cached probe serves every database.
			float[][] custom = SyntheticManifest.vectors(OTHER_SEED, PROBES, DIM);
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.checkCached(plain, manifest, custom).verdict());
			assertEquals(1, server.embeddingRequests().size());

			FingerprintChecker.checkCached(
				new ModelServerEmbeddingProvider(server.address(), "other", DIM, ServerAuth.none()),
				manifest, null);
			assertEquals(2, server.embeddingRequests().size());

			FingerprintChecker.checkCached(keyed(server), manifest, null);
			assertEquals(3, server.embeddingRequests().size());
			FingerprintChecker.checkCached(keyed(server), manifest, null);
			assertEquals(3, server.embeddingRequests().size());

			FingerprintChecker.forget(plain);
			FingerprintChecker.checkCached(plain, manifest, null);
			assertEquals(4, server.embeddingRequests().size());

			Optional<FingerprintResult> last = FingerprintChecker.lastResult(server.address(),
				"m", ServerAuth.none().keyIdentity());
			assertTrue(last.isPresent());
			assertEquals(Verdict.PUBLISHED, last.get().verdict());
			assertTrue(FingerprintChecker.lastResult(server.address(), "never-checked", "none")
					.isEmpty());
		}
	}

	@Test
	void checkFailedIsNotCached() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			server.embeddingsReply((auth, body) -> new Reply(500, "{\"error\":\"boom\"}"));
			ModelServerEmbeddingProvider provider = provider(server);
			assertEquals(Verdict.CHECK_FAILED,
				FingerprintChecker.checkCached(provider, manifest, null).verdict());
			assertEquals(Verdict.CHECK_FAILED,
				FingerprintChecker.lastResult(server.address(), "m", "none").get().verdict());
			int failedRequests = server.embeddingRequests().size();

			server.embeddingsReply(null);
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.checkCached(provider, manifest, null).verdict());
			assertEquals(failedRequests + 1, server.embeddingRequests().size());
		}
	}

	@Test
	void failureDetailNeverContainsTheKey() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.embeddingsReply((auth, body) -> new Reply(500,
				"{\"error\":\"bad token " + auth + "\",\"raw\":\"" + KEY + "\"}"));
			FingerprintResult result = FingerprintChecker.check(keyed(server), manifest, null);
			assertEquals(Verdict.CHECK_FAILED, result.verdict());
			assertFalse(result.detail().contains(KEY), result.detail());
			assertFalse(result.toString().contains(KEY), result.toString());
			assertTrue(result.detail().contains("500"), result.detail());
		}
	}

	@Test
	void reportsContextBelowCap() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			server.contextSize(OptionalInt.of(4096));
			FingerprintResult small = FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(OptionalInt.of(4096), small.serverContext());
			assertTrue(small.contextBelow(InputRule.DEFAULT));

			server.contextSize(OptionalInt.of(32768));
			FingerprintResult enough = FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(OptionalInt.of(32768), enough.serverContext());
			assertFalse(enough.contextBelow(InputRule.DEFAULT));
			assertTrue(enough.contextBelow(InputRule.DEFAULT.withMaxTokens(32768)));

			server.contextSize(OptionalInt.empty());
			FingerprintResult unknown = FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(OptionalInt.empty(), unknown.serverContext());
			assertFalse(unknown.contextBelow(InputRule.DEFAULT));
			assertEquals(Verdict.PUBLISHED, unknown.verdict());
		}
	}

	@Test
	void failingPropsOnlySkipsTheContext() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			for (Reply props : List.of(new Reply(500, "{\"error\":\"boom\"}"),
				new Reply(200, "not json"), new Reply(200, "{\"n_ctx\":\"many\"}"))) {
				server.propsReply(props);
				FingerprintResult result =
					FingerprintChecker.check(provider(server), manifest, null);
				assertEquals(Verdict.PUBLISHED, result.verdict(), props.toString());
				assertEquals(OptionalInt.empty(), result.serverContext(), props.toString());
				assertFalse(result.contextBelow(InputRule.DEFAULT));
			}
		}
	}

	@Test
	void nonFiniteVectorIsDifferent() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			// 1e60 is a valid JSON number that overflows float to infinity.
			server.embeddingsReply(
				(auth, body) -> new Reply(200, answer(manifest.vectors(), 3, 7, "1e60")));
			FingerprintResult result = FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(Verdict.DIFFERENT, result.verdict());
			assertTrue(Double.isNaN(result.minCosine()));
			assertTrue(result.detail().contains("non-finite"), result.detail());
		}
	}

	@Test
	void nullProbeValueIsCheckFailedAndNotCached() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.embeddingsReply(
				(auth, body) -> new Reply(200, answer(manifest.vectors(), 3, 7, "null")));
			ModelServerEmbeddingProvider provider = provider(server);
			assertEquals(Verdict.CHECK_FAILED,
				FingerprintChecker.checkCached(provider, manifest, null).verdict());
			assertEquals(Verdict.CHECK_FAILED,
				FingerprintChecker.checkCached(provider, manifest, null).verdict());
			assertEquals(2, server.embeddingRequests().size());
		}
	}

	@Test
	void probeTimesOutPerAttemptAndTriesTwice() throws Exception {
		String timeout = ModelServerEmbeddingProvider.PROBE_TIMEOUT_SECONDS_PROPERTY;
		String attempts = ModelServerEmbeddingProvider.PROBE_ATTEMPTS_PROPERTY;
		assertEquals(30, ModelServerEmbeddingProvider.DEFAULT_PROBE_TIMEOUT_SECONDS);
		assertEquals(2, ModelServerEmbeddingProvider.DEFAULT_PROBE_ATTEMPTS);
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			// Far longer than any timeout here: a missed timeout would take 40 s per attempt.
			server.embeddingsReply((auth, body) -> {
				try {
					Thread.sleep(40_000);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				return null;
			});
			System.setProperty(timeout, "1");
			long start = System.nanoTime();
			FingerprintResult result = FingerprintChecker.check(provider(server), manifest, null);
			long millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
			assertEquals(Verdict.CHECK_FAILED, result.verdict());
			assertEquals(2, server.embeddingRequests().size());
			// Two 1 s attempts: well under one default 30 s attempt, so the override applied.
			assertTrue(millis < 30_000, "took " + millis + " ms");

			System.setProperty(attempts, "1");
			FingerprintChecker.check(provider(server), manifest, null);
			assertEquals(3, server.embeddingRequests().size());
		}
		finally {
			System.clearProperty(timeout);
			System.clearProperty(attempts);
		}
	}

	@Test
	void lateFailureFromBeforeForgetKeepsNewerProbe() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			Gate gate = gateFirst(server, new Reply(400, "{\"error\":\"bad\"}"), () -> null);
			ModelServerEmbeddingProvider provider = provider(server);
			CompletableFuture<FingerprintResult> old = CompletableFuture
					.supplyAsync(() -> FingerprintChecker.check(provider, manifest, null));
			gate.awaitEntered();
			FingerprintChecker.forget(provider);
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.check(provider, manifest, null).verdict());
			gate.open();
			assertEquals(Verdict.CHECK_FAILED, old.get(10, TimeUnit.SECONDS).verdict());

			int requests = server.embeddingRequests().size();
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.checkCached(provider, manifest, null).verdict());
			assertEquals(requests, server.embeddingRequests().size());
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.lastResult(server.address(), "m", "none").get().verdict());
		}
	}

	@Test
	void olderSuccessDoesNotOverwriteNewer() throws Exception {
		float[][] other = SyntheticManifest.vectors(OTHER_SEED, PROBES, DIM);
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			Gate gate = gateFirst(server, new Reply(200, answer(other, -1, -1, null)), () -> null);
			ModelServerEmbeddingProvider provider = provider(server);
			CompletableFuture<FingerprintResult> old = CompletableFuture
					.supplyAsync(() -> FingerprintChecker.check(provider, manifest, null));
			gate.awaitEntered();
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.check(provider, manifest, null).verdict());
			gate.open();
			assertEquals(Verdict.DIFFERENT, old.get(10, TimeUnit.SECONDS).verdict());

			int requests = server.embeddingRequests().size();
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.checkCached(provider, manifest, null).verdict());
			assertEquals(requests, server.embeddingRequests().size());
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.lastResult(server.address(), "m", "none").get().verdict());
		}
	}

	@Test
	void newerFailureKeepsOlderSuccessOut() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			Gate gate =
				gateFirst(server, null, () -> new Reply(400, "{\"error\":\"bad\"}"));
			ModelServerEmbeddingProvider provider = provider(server);
			CompletableFuture<FingerprintResult> old = CompletableFuture
					.supplyAsync(() -> FingerprintChecker.check(provider, manifest, null));
			gate.awaitEntered();
			assertEquals(Verdict.CHECK_FAILED,
				FingerprintChecker.check(provider, manifest, null).verdict());
			gate.open();
			assertEquals(Verdict.PUBLISHED, old.get(10, TimeUnit.SECONDS).verdict());
			assertEquals(Verdict.CHECK_FAILED,
				FingerprintChecker.lastResult(server.address(), "m", "none").get().verdict());

			server.embeddingsReply(null);
			int requests = server.embeddingRequests().size();
			assertEquals(Verdict.PUBLISHED,
				FingerprintChecker.checkCached(provider, manifest, null).verdict());
			assertEquals(requests + 1, server.embeddingRequests().size());
		}
	}

	@Test
	void clearingTheCacheStopsChecksInFlight() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			Gate gate = gateFirst(server, null, () -> null);
			ModelServerEmbeddingProvider provider = provider(server);
			CompletableFuture<FingerprintResult> old = CompletableFuture
					.supplyAsync(() -> FingerprintChecker.check(provider, manifest, null));
			gate.awaitEntered();
			FingerprintChecker.clearCacheForTests();
			gate.open();
			assertEquals(Verdict.PUBLISHED, old.get(10, TimeUnit.SECONDS).verdict());
			assertTrue(FingerprintChecker.lastResult(server.address(), "m", "none").isEmpty());
			FingerprintChecker.checkCached(provider, manifest, null);
			assertEquals(2, server.embeddingRequests().size());
		}
	}

	@Test
	void failedContextIsAskedAgainOnTheNextCheck() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			server.contextSize(OptionalInt.of(4096));
			server.propsReply(new Reply(503, "{\"error\":\"loading\"}"));
			ModelServerEmbeddingProvider provider = provider(server);
			FingerprintResult first = FingerprintChecker.checkCached(provider, manifest, null);
			assertEquals(Verdict.PUBLISHED, first.verdict());
			assertEquals(OptionalInt.empty(), first.serverContext());

			server.propsReply(null);
			FingerprintResult second = FingerprintChecker.checkCached(provider, manifest, null);
			assertEquals(OptionalInt.of(4096), second.serverContext());
			assertTrue(second.contextBelow(InputRule.DEFAULT));
			assertEquals(1, server.embeddingRequests().size());

			// Once the server answered, the context is kept like the probe.
			int props = server.propsRequests();
			assertEquals(OptionalInt.of(4096),
				FingerprintChecker.checkCached(provider, manifest, null).serverContext());
			assertEquals(props, server.propsRequests());
		}
	}

	@Test
	void serverWithoutContextIsNotAskedAgain() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			ModelServerEmbeddingProvider provider = provider(server);
			FingerprintChecker.checkCached(provider, manifest, null);
			int props = server.propsRequests();
			assertEquals(1, props);
			assertEquals(OptionalInt.empty(),
				FingerprintChecker.checkCached(provider, manifest, null).serverContext());
			assertEquals(props, server.propsRequests());
		}
	}

	@Test
	void interruptWhileAskingContextIsCheckFailed() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			server.contextSize(OptionalInt.of(32768));
			CountDownLatch atProps = new CountDownLatch(1);
			CountDownLatch release = new CountDownLatch(1);
			server.onProps(() -> {
				atProps.countDown();
				try {
					release.await(10, TimeUnit.SECONDS);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			});
			ModelServerEmbeddingProvider provider = provider(server);
			AtomicReference<FingerprintResult> result = new AtomicReference<>();
			AtomicBoolean stillInterrupted = new AtomicBoolean();
			Thread checker = new Thread(() -> {
				result.set(FingerprintChecker.check(provider, manifest, null));
				stillInterrupted.set(Thread.currentThread().isInterrupted());
			});
			checker.start();
			assertTrue(atProps.await(10, TimeUnit.SECONDS));
			checker.interrupt();
			checker.join(10_000);
			release.countDown();
			assertFalse(checker.isAlive());
			assertEquals(Verdict.CHECK_FAILED, result.get().verdict());
			assertTrue(result.get().detail().contains("interrupted"), result.get().detail());
			assertTrue(stillInterrupted.get());
		}
	}

	@Test
	void interruptedProbeIsNotRecorded() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			ModelServerEmbeddingProvider provider = provider(server);
			assertEquals(Verdict.PUBLISHED, FingerprintChecker.check(provider, manifest, null)
					.verdict());
			CountDownLatch atProbe = new CountDownLatch(1);
			CountDownLatch release = new CountDownLatch(1);
			server.embeddingsReply((auth, body) -> {
				atProbe.countDown();
				try {
					release.await(10, TimeUnit.SECONDS);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				return null;
			});
			AtomicReference<FingerprintResult> result = new AtomicReference<>();
			Thread checker =
				new Thread(() -> result.set(FingerprintChecker.check(provider, manifest, null)));
			checker.start();
			assertTrue(atProbe.await(10, TimeUnit.SECONDS));
			checker.interrupt();
			checker.join(10_000);
			release.countDown();
			assertFalse(checker.isAlive());
			assertEquals(Verdict.CHECK_FAILED, result.get().verdict());
			// The interrupt says nothing about the server: the earlier answer stays.
			assertEquals(Verdict.PUBLISHED, FingerprintChecker
					.lastResult(server.address(), "m", provider.keyIdentity())
					.orElseThrow()
					.verdict());
		}
	}

	@Test
	void forgetClearsLastResult() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			ModelServerEmbeddingProvider provider = provider(server);
			FingerprintChecker.checkCached(provider, manifest, null);
			assertTrue(FingerprintChecker.lastResult(server.address(), "m", "none").isPresent());
			FingerprintChecker.forget(provider);
			assertTrue(FingerprintChecker.lastResult(server.address(), "m", "none").isEmpty());
		}
	}

	@Test
	void checkInFlightDuringForgetIsNotCached() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.vectorFor(answering(manifest.vectors()));
			CountDownLatch entered = new CountDownLatch(1);
			CountDownLatch release = new CountDownLatch(1);
			AtomicBoolean first = new AtomicBoolean(true);
			server.embeddingsReply((auth, body) -> {
				if (first.getAndSet(false)) {
					entered.countDown();
					try {
						release.await(10, TimeUnit.SECONDS);
					}
					catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
				}
				return null;
			});
			ModelServerEmbeddingProvider provider = provider(server);
			CompletableFuture<FingerprintResult> inFlight = CompletableFuture
					.supplyAsync(() -> FingerprintChecker.checkCached(provider, manifest, null));
			assertTrue(entered.await(10, TimeUnit.SECONDS));
			FingerprintChecker.forget(provider);
			release.countDown();
			// The caller still gets its own answer, but the session does not keep it.
			assertEquals(Verdict.PUBLISHED, inFlight.get(10, TimeUnit.SECONDS).verdict());
			assertTrue(FingerprintChecker.lastResult(server.address(), "m", "none").isEmpty());
			FingerprintChecker.checkCached(provider, manifest, null);
			assertEquals(2, server.embeddingRequests().size());
		}
	}

	@Test
	void reportedContextReadsTopLevelPropsAndVllmModelList() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.contextSize(OptionalInt.of(8192));
			server.topLevelContext(true);
			assertEquals(OptionalInt.of(8192), provider(server).reportedContext());

			server.contextSize(OptionalInt.empty());
			server.modelsListed(List.of("m"));
			server.maxModelLen(OptionalInt.of(16384));
			assertEquals(OptionalInt.of(16384), provider(server).reportedContext());
			// Only the configured model's length counts.
			assertEquals(OptionalInt.empty(), new ModelServerEmbeddingProvider(server.address(),
				"unlisted", DIM, ServerAuth.none()).reportedContext());
		}
	}

	private static ModelServerEmbeddingProvider provider(FakeEmbeddingServer server) {
		return new ModelServerEmbeddingProvider(server.address(), "m", DIM, ServerAuth.none());
	}

	private static ModelServerEmbeddingProvider keyed(FakeEmbeddingServer server) {
		ServerAuth auth = ServerAuth.resolve(URI.create(server.address()),
			Map.of("EBSIM_API_KEY", KEY)::get, new ServerAuth.AuthSettings("", null));
		return new ModelServerEmbeddingProvider(server.address(), "m", DIM, auth);
	}

	/** Answers each of the manifest's probes with the vector of the same index. */
	private java.util.function.Function<String, float[]> answering(float[][] vectors) {
		Map<String, float[]> byProbe = new HashMap<>();
		for (int i = 0; i < vectors.length; i++) {
			byProbe.put(manifest.probes().get(i), vectors[i]);
		}
		return text -> {
			float[] vector = byProbe.get(text);
			if (vector == null) {
				throw new IllegalArgumentException("not a probe: " + text);
			}
			return vector;
		};
	}

	/** Latches around the first {@code /v1/embeddings} request: see {@link #gateFirst}. */
	private record Gate(CountDownLatch entered, CountDownLatch release) {
		void awaitEntered() throws InterruptedException {
			assertTrue(entered.await(10, TimeUnit.SECONDS), "first request never arrived");
		}

		void open() {
			release.countDown();
		}
	}

	/**
	 * Holds the server's first {@code /v1/embeddings} request until the gate opens, then answers
	 * it with {@code first}; later requests get {@code later}. A null reply is the normal answer.
	 */
	private static Gate gateFirst(FakeEmbeddingServer server, Reply first,
			Supplier<Reply> later) {
		Gate gate = new Gate(new CountDownLatch(1), new CountDownLatch(1));
		AtomicBoolean isFirst = new AtomicBoolean(true);
		server.embeddingsReply((auth, body) -> {
			if (!isFirst.getAndSet(false)) {
				return later.get();
			}
			gate.entered().countDown();
			try {
				gate.release().await(10, TimeUnit.SECONDS);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
			return first;
		});
		return gate;
	}

	/**
	 * An embeddings answer with {@code vectors}, where value {@code position} of vector
	 * {@code probe} is the raw JSON {@code token}.
	 */
	private static String answer(float[][] vectors, int probe, int position, String token) {
		StringBuilder json = new StringBuilder("{\"object\":\"list\",\"data\":[");
		for (int i = 0; i < vectors.length; i++) {
			json.append(i == 0 ? "" : ",").append("{\"index\":").append(i).append(
				",\"embedding\":[");
			for (int j = 0; j < vectors[i].length; j++) {
				json.append(j == 0 ? "" : ",");
				json.append(i == probe && j == position ? token : Float.toString(vectors[i][j]));
			}
			json.append("]}");
		}
		return json.append("]}").toString();
	}

	/** A unit vector at exactly {@code cosine} to the unit vector {@code v}. */
	private static float[] rotated(float[] v, double cosine, Random random) {
		double[] u = new double[v.length];
		double dot = 0;
		for (int i = 0; i < v.length; i++) {
			u[i] = random.nextGaussian();
			dot += u[i] * v[i];
		}
		double norm = 0;
		for (int i = 0; i < v.length; i++) {
			u[i] -= dot * v[i];
			norm += u[i] * u[i];
		}
		norm = Math.sqrt(norm);
		double sine = Math.sqrt(1 - cosine * cosine);
		float[] out = new float[v.length];
		for (int i = 0; i < v.length; i++) {
			out[i] = (float) (cosine * v[i] + sine * u[i] / norm);
		}
		return out;
	}
}
