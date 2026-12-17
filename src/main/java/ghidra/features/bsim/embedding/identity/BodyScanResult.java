package ghidra.features.bsim.embedding.identity;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The result of the local scan of a 1.3.x database's stored bodies, cached in
 * {@code embedding-bsim.properties} together with the state of {@code functions.tsv} it was
 * computed from.
 *
 * @param rows the rows the store accepts
 * @param differing of those, the rows whose stored body differs from what EBSim now sends (at
 *            most {@code rows})
 * @param functionsSize the size of {@code functions.tsv} in bytes, noted before the scan read it
 * @param functionsModifiedMillis the last-modified time of {@code functions.tsv} in epoch
 *            milliseconds, noted before the scan read it
 */
public record BodyScanResult(int rows, int differing, long functionsSize,
		long functionsModifiedMillis) {

	public BodyScanResult {
		if (rows < 0 || differing < 0 || differing > rows) {
			throw new IllegalArgumentException(
				"Invalid scan counts: " + differing + " of " + rows + " rows differ");
		}
	}

	/**
	 * Whether this result still describes {@code functionsFile}: its size and last-modified time
	 * are both unchanged since the scan.
	 *
	 * @param functionsFile the database's {@code functions.tsv}
	 * @return true if the file has the size and last-modified time noted by the scan; false if
	 *         either changed or the file is gone
	 * @throws IOException if the file's attributes cannot be read
	 */
	public boolean currentFor(Path functionsFile) throws IOException {
		if (!Files.isRegularFile(functionsFile)) {
			return false;
		}
		return Files.size(functionsFile) == functionsSize &&
			Files.getLastModifiedTime(functionsFile).toMillis() == functionsModifiedMillis;
	}
}
