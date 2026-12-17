package ghidra.features.bsim.embedding.identity;

import java.nio.file.Path;
import java.util.Objects;
import java.util.Optional;

import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;

/**
 * What a database records about its identity and what this session knows of its server, for
 * status displays (see {@link IdentityGuard#report}).
 *
 * @param database the identity the database records, or why it records none
 * @param lastServerDecision the decision for the last fingerprint check of the configured server
 *            in this session, or a local connection or database recovery warning
 * @param backupPresent whether {@code functions.tsv.before-rebuild} is in the database folder
 * @param lockFile the rebuild lock file, while one exists
 * @param reembedOffered whether the one-time offer to re-embed the differing rows was shown
 * @param lastServerVerdict the last server fingerprint verdict, when there was a check
 */
public record IdentityReport(DatabaseIdentity database, Optional<IdentityDecision> lastServerDecision,
		boolean backupPresent, Optional<Path> lockFile, boolean reembedOffered,
		Optional<Verdict> lastServerVerdict) {

	public IdentityReport {
		Objects.requireNonNull(database, "database");
		Objects.requireNonNull(lastServerDecision, "lastServerDecision");
		Objects.requireNonNull(lockFile, "lockFile");
		Objects.requireNonNull(lastServerVerdict, "lastServerVerdict");
	}
}
