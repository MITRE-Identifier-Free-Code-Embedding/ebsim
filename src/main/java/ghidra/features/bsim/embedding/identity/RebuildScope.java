package ghidra.features.bsim.embedding.identity;

/** Which stored rows a rebuild re-embeds. */
public enum RebuildScope {
	/** Every row the store accepts: Rebuild vectors. */
	ALL_ROWS,
	/**
	 * Only the rows whose stored body differs from what EBSim now sends
	 * ({@code LocalEmbeddingBsimStore.storedBodyDiffers}): the one-time re-embed of a 1.3.x
	 * database.
	 */
	DIFFERING_ROWS
}
