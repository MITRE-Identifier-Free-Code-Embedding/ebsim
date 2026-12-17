package ghidra.features.bsim.embedding.identity;

import java.nio.file.Path;
import java.util.Objects;

/**
 * What a rebuild of a database's vectors did.
 *
 * @param scope which rows were re-embedded
 * @param rows the rows the store accepts
 * @param reembedded of those, the rows whose vector was replaced
 * @param unchanged of those, the rows copied as they were ({@link RebuildScope#DIFFERING_ROWS}
 *            only; 0 for {@link RebuildScope#ALL_ROWS})
 * @param keptVerbatim the other lines copied as they were: blank lines, comments and rows the store
 *            does not accept
 * @param cutInputs how many inputs the provider cut to fit the server's token cap
 * @param backup the previous {@code functions.tsv}, kept until the user deletes it
 * @param recorded the identity recorded for the database
 * @param nameNote a sentence saying the stored listed model name was replaced by the server's,
 *            naming both; null when the name did not change or none was stored
 */
public record RebuildResult(RebuildScope scope, int rows, int reembedded, int unchanged,
		int keptVerbatim, int cutInputs, Path backup, DatabaseIdentity recorded,
		String nameNote) {

	public RebuildResult {
		Objects.requireNonNull(scope, "scope");
		Objects.requireNonNull(backup, "backup");
		Objects.requireNonNull(recorded, "recorded");
		if (rows < 0 || reembedded < 0 || unchanged < 0 || keptVerbatim < 0 || cutInputs < 0) {
			throw new IllegalArgumentException("Negative rebuild counts");
		}
		if (reembedded + unchanged != rows) {
			throw new IllegalArgumentException(reembedded + " re-embedded and " + unchanged +
				" unchanged rows do not make " + rows);
		}
		if (scope == RebuildScope.ALL_ROWS && unchanged != 0) {
			throw new IllegalArgumentException("A rebuild of all rows leaves none unchanged");
		}
	}
}
