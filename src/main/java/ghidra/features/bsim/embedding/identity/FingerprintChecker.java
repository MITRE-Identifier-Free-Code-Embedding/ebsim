package ghidra.features.bsim.embedding.identity;

import java.io.IOException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;

import ghidra.features.bsim.embedding.identity.FingerprintManifest.FingerprintUnavailableException;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider.ReportedContext;

/**
 * Tells which model a server runs by its fingerprint: the manifest's probes are embedded in one
 * request and compared with the manifest's reference vectors (see {@link FingerprintMatcher}),
 * then, when they do not match, with the database's custom probe vectors.
 *
 * <p>
 * The server's probe vectors and reported context are kept for the session per server address,
 * listed model name and API key identity ({@link ModelServerEmbeddingProvider#keyIdentity()}, a
 * hash prefix, never the key), so {@link #checkCached} asks the server once. The verdict is
 * recomputed on every call against the manifest and custom vectors given, so one cached probe
 * serves every database. A failed check is never cached: the next call asks again. A check
 * interrupted by its caller is not recorded at all, so {@link #lastResult} keeps the answer it
 * had: the interrupt says nothing about the server. A context the
 * server could not give (no answer, timeout, 408, 429 or 5xx) is asked again on the next
 * {@link #checkCached}, without probing again. Nothing here logs; keys and vectors never reach a
 * message.
 *
 * <p>
 * A server that answers with vectors of another dimension, or with a non-finite or all-zero
 * vector, runs a {@link Verdict#DIFFERENT different} model. An answer that cannot be read as
 * vectors (a {@code null} or non-numeric value, a missing vector, another number of vectors) is
 * a server fault, not another model: it is {@link Verdict#CHECK_FAILED} and, like every failure,
 * not cached.
 *
 * <p>
 * Checks of one key may overlap, so every entry records the tick its check started at, from one
 * clock that also ticks for every {@link #forget}; the latest forget's tick is the epoch. A check
 * keeps its answer only if no forget came after it started (the epoch is older than its start)
 * and the key holds nothing from a later start. A failure replaces only an entry from the same or
 * an earlier start, leaving a marker that keeps earlier checks still running from putting their
 * answer back. So a forgotten key is never filled by a check that started before, a newer answer
 * is never replaced by an older one, and the cache holds one entry per key it was asked about,
 * until that key is forgotten. A forget of any key stops every check then running from caching;
 * those keys are probed again on their next check.
 */
public final class FingerprintChecker {

	/** How the detail of a failed check starts; the reason follows. */
	static final String COULD_NOT_CHECK = "The server's model could not be checked: ";

	/** The most characters of a failure reason a detail quotes. */
	private static final int MAX_REASON = 300;

	private record CacheKey(String serverAddress, String modelId, String keyIdentity) {
		static CacheKey of(ModelServerEmbeddingProvider provider) {
			return new CacheKey(provider.serverAddress(), provider.modelId(),
				provider.keyIdentity());
		}
	}

	/** One server's answer to the probes: its vectors as sent, and what it says of its context. */
	private record CachedProbe(float[][] vectors, ReportedContext context) {
	}

	/**
	 * What the session knows of one key: the tick its check started at, the server's probe (null
	 * after a failed check) and the last result.
	 */
	private record Entry(long started, CachedProbe probe, FingerprintResult last) {
	}

	/** Guards the cache and first-probe tracking. Never held during I/O. */
	private static final Object LOCK = new Object();
	private static final Map<CacheKey, Entry> ENTRIES = new HashMap<>();
	// The per-launch API key identifies the generation. Forgetting vectors does not make it new.
	private static final Set<CacheKey> BUILTIN_PROBES_STARTED = new HashSet<>();
	/** Ticks once for every check started, every {@link #forget} and every clear. */
	private static long clock;
	/** The tick of the latest {@link #forget} or clear. */
	private static long epoch;

	private FingerprintChecker() {
	}

	/**
	 * Probes the server now, whatever the cache holds, and keeps its answer for
	 * {@link #checkCached}. It waits at most for the probe (about 60.5 s at the defaults, see
	 * {@link ModelServerEmbeddingProvider#embedProbeVectors}) and then the context (at most about
	 * 20 s, see {@link ModelServerEmbeddingProvider#askContext}): about 80.5 s when both hang,
	 * plus connecting, limited to 10 s per request. A timeout on the first probe for a built-in
	 * launcher can trigger one longer retry instead.
	 *
	 * @param provider the configured server, model and key
	 * @param manifest the shipped fingerprint; null gives {@link Verdict#CHECK_FAILED} and
	 *            changes nothing kept
	 * @param databaseCustomVectors the database's custom probe vectors, or null when the database
	 *            has no custom identity
	 * @return the verdict; a failure, or an interrupt (the thread's interrupt flag is set again,
	 *         and nothing is recorded), is {@link Verdict#CHECK_FAILED} with the reason, API key
	 *         removed, never an exception
	 */
	public static FingerprintResult check(ModelServerEmbeddingProvider provider,
			FingerprintManifest manifest, float[][] databaseCustomVectors) {
		Objects.requireNonNull(provider, "provider");
		if (manifest == null) {
			return failed(FingerprintUnavailableException.MISSING);
		}
		CacheKey key = CacheKey.of(provider);
		long started;
		boolean firstBuiltinProbe;
		synchronized (LOCK) {
			started = ++clock;
			firstBuiltinProbe = provider.isBuiltin() && BUILTIN_PROBES_STARTED.add(key);
		}
		CachedProbe probe;
		try {
			float[][] vectors = provider.embedProbeVectors(manifest.probes(), firstBuiltinProbe);
			probe = new CachedProbe(vectors, provider.askContext());
		}
		catch (InterruptedException e) {
			// Interrupted by the caller (a cancelled search): nothing is known about the server,
			// so nothing is kept and the last result stays as it was.
			Thread.currentThread().interrupt();
			return failed(couldNotCheck("the check was interrupted."));
		}
		catch (IOException | RuntimeException e) {
			String detail = provider.isBuiltin() && ModelServerEmbeddingProvider.isResponseTimeout(e)
				? "The built-in engine was too slow to answer the model fingerprint check. Try again."
				: couldNotCheck(reason(provider, e));
			return keepFailure(key, started, failed(detail));
		}
		FingerprintResult result = verdict(probe, manifest, databaseCustomVectors);
		// A reconnect verifies and caches the replacement under its own key.
		if (!key.equals(CacheKey.of(provider))) {
			return result;
		}
		synchronized (LOCK) {
			Entry entry = ENTRIES.get(key);
			if (started > epoch && (entry == null || entry.started() < started)) {
				ENTRIES.put(key, new Entry(started, probe, result));
			}
		}
		return result;
	}

	/**
	 * {@link #check}, but without probing the server again when this session already probed the
	 * same server address, model name and key successfully. If the server could not give its
	 * context then, only the context is asked again.
	 */
	public static FingerprintResult checkCached(ModelServerEmbeddingProvider provider,
			FingerprintManifest manifest, float[][] databaseCustomVectors) {
		Objects.requireNonNull(provider, "provider");
		Optional<FingerprintResult> answered =
			answerWithoutRequest(provider, manifest, databaseCustomVectors);
		if (answered.isPresent()) {
			return answered.get();
		}
		CacheKey key = CacheKey.of(provider);
		Entry entry;
		synchronized (LOCK) {
			entry = ENTRIES.get(key);
		}
		if (manifest == null || entry == null || entry.probe() == null) {
			return check(provider, manifest, databaseCustomVectors);
		}
		CachedProbe probe = entry.probe();
		if (!probe.context().definite()) {
			try {
				probe = new CachedProbe(probe.vectors(), provider.askContext());
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				return failed(couldNotCheck("the check was interrupted."));
			}
		}
		FingerprintResult result = verdict(probe, manifest, databaseCustomVectors);
		if (!key.equals(CacheKey.of(provider))) {
			return result;
		}
		synchronized (LOCK) {
			if (ENTRIES.get(key) == entry) {
				ENTRIES.put(key, new Entry(entry.started(), probe, result));
			}
		}
		return result;
	}

	/**
	 * What {@link #checkCached} answers when it needs no request: without a manifest (always a
	 * failure), or when this session already probed the key and has a definite context. Empty when
	 * {@link #checkCached} would ask the server.
	 *
	 * @param provider the configured server, model and key
	 * @param manifest the shipped fingerprint, or null
	 * @param databaseCustomVectors the database's custom probe vectors, or null
	 * @return the result, or empty when a request is needed
	 */
	static Optional<FingerprintResult> answerWithoutRequest(ModelServerEmbeddingProvider provider,
			FingerprintManifest manifest, float[][] databaseCustomVectors) {
		Objects.requireNonNull(provider, "provider");
		if (manifest == null) {
			return Optional.of(failed(FingerprintUnavailableException.MISSING));
		}
		CacheKey key = CacheKey.of(provider);
		Entry entry;
		synchronized (LOCK) {
			entry = ENTRIES.get(key);
		}
		if (entry == null || entry.probe() == null || !entry.probe().context().definite()) {
			return Optional.empty();
		}
		FingerprintResult result = verdict(entry.probe(), manifest, databaseCustomVectors);
		synchronized (LOCK) {
			if (ENTRIES.get(key) == entry) {
				ENTRIES.put(key, new Entry(entry.started(), entry.probe(), result));
			}
		}
		return Optional.of(result);
	}

	/**
	 * The result of the latest check of this server, model and key in this session, failed or
	 * not.
	 *
	 * @param serverAddress the server address in any form the provider accepts
	 * @param modelId the listed model name
	 * @param keyIdentity {@link ModelServerEmbeddingProvider#keyIdentity()} of the key used
	 * @return that result, or empty when none was checked since the last {@link #forget}
	 */
	public static Optional<FingerprintResult> lastResult(String serverAddress, String modelId,
			String keyIdentity) {
		if (serverAddress == null || modelId == null || keyIdentity == null) {
			return Optional.empty();
		}
		String normalized;
		try {
			normalized = ModelServerEmbeddingProvider.normalizeModelsUri(serverAddress).toString();
		}
		catch (IllegalArgumentException e) {
			return Optional.empty();
		}
		Entry entry;
		synchronized (LOCK) {
			entry = ENTRIES.get(new CacheKey(normalized, modelId.trim(), keyIdentity));
		}
		return entry == null ? Optional.empty() : Optional.of(entry.last());
	}

	/** Reclassifies the last probe for this database without a network request or a cache write. */
	static Optional<FingerprintResult> lastResultForReport(ModelServerEmbeddingProvider provider,
			FingerprintManifest manifest, float[][] databaseCustomVectors) {
		Entry entry;
		synchronized (LOCK) {
			entry = ENTRIES.get(CacheKey.of(provider));
		}
		if (entry == null) {
			return Optional.empty();
		}
		return Optional.of(manifest == null || entry.probe() == null ? entry.last()
				: verdict(entry.probe(), manifest, databaseCustomVectors));
	}

	/**
	 * Drops what this session knows about the provider's server, model and key (after a
	 * connection change or an error), so the next check asks the server again. It drops the
	 * {@link #lastResult} too: a caller that wants to report the last result must read it before
	 * calling this. A check still running, of this key or any other, keeps neither its probe nor
	 * its result. The failure a search keeps for this key ({@link IdentityGuard}) is dropped too.
	 */
	public static void forget(ModelServerEmbeddingProvider provider) {
		CacheKey key = CacheKey.of(provider);
		synchronized (LOCK) {
			epoch = ++clock;
			ENTRIES.remove(key);
		}
		// A failure search keeps for this key is forgotten too, so the next search asks again.
		IdentityGuard.forgetSearchFailure(provider);
	}

	/** Drops everything kept; a check still running keeps nothing. */
	static void clearCacheForTests() {
		synchronized (LOCK) {
			epoch = ++clock;
			ENTRIES.clear();
			BUILTIN_PROBES_STARTED.clear();
		}
	}

	/**
	 * Records a failed check that started at {@code started}, unless a forget came after it
	 * started or the key holds an entry from a later start: the entry becomes a failure marker,
	 * so no probe is kept and the next {@link #checkCached} probes again.
	 */
	private static FingerprintResult keepFailure(CacheKey key, long started,
			FingerprintResult result) {
		synchronized (LOCK) {
			Entry entry = ENTRIES.get(key);
			if (started > epoch && (entry == null || entry.started() <= started)) {
				ENTRIES.put(key, new Entry(started, null, result));
			}
		}
		return result;
	}

	private static FingerprintResult verdict(CachedProbe probe, FingerprintManifest manifest,
			float[][] custom) {
		float[][] server = probe.vectors();
		String model = manifest.modelId();
		double published = FingerprintMatcher.minCosine(manifest.cosines(server));
		if (manifest.matches(server)) {
			return new FingerprintResult(Verdict.PUBLISHED, published,
				"The server runs " + model + " (lowest probe cosine " + cosine(published) + ").",
				probe.context().tokens(), server);
		}
		if (custom != null && FingerprintMatcher.matches(custom, server, manifest.threshold())) {
			double min = FingerprintMatcher.minCosine(FingerprintMatcher.cosines(custom, server));
			return new FingerprintResult(Verdict.DATABASE_CUSTOM, min,
				"The server runs this database's custom model, not " + model +
					" (lowest probe cosine " + cosine(min) + ").",
				probe.context().tokens(), server);
		}
		return new FingerprintResult(Verdict.DIFFERENT, published,
			"The server runs a different model, not " + model + ": " +
				why(server, manifest, published) + ".",
			probe.context().tokens(), server);
	}

	/** Why the server's vectors do not match the manifest's. */
	private static String why(float[][] server, FingerprintManifest manifest, double min) {
		for (float[] vector : server) {
			if (vector == null || vector.length != manifest.dimension()) {
				return "its vectors have " + (vector == null ? 0 : vector.length) +
					" dimensions, " + manifest.modelId() + "'s have " + manifest.dimension();
			}
		}
		if (Double.isNaN(min)) {
			return "a probe vector holds a non-finite value or is all zero";
		}
		return "the lowest probe cosine is " + cosine(min) + ", below the required " +
			manifest.threshold();
	}

	/**
	 * A cosine for people, rounded down to 4 decimals, so a value below the threshold never
	 * prints as the threshold.
	 */
	private static String cosine(double value) {
		return String.format(Locale.ROOT, "%.4f", Math.floor(value * 10_000) / 10_000);
	}

	private static String couldNotCheck(String reason) {
		return COULD_NOT_CHECK + reason;
	}

	/** The first line of the failure's message, API key removed and shortened. */
	private static String reason(ModelServerEmbeddingProvider provider, Exception e) {
		String message = e.getMessage();
		if (message == null || message.isBlank()) {
			return e.getClass().getSimpleName() + ".";
		}
		String line = provider.redact(message.lines().findFirst().orElse("").strip());
		if (line.length() > MAX_REASON) {
			line = line.substring(0, MAX_REASON) + "...";
		}
		return line;
	}

	private static FingerprintResult failed(String detail) {
		return new FingerprintResult(Verdict.CHECK_FAILED, Double.NaN, detail,
			OptionalInt.empty(), null);
	}
}
