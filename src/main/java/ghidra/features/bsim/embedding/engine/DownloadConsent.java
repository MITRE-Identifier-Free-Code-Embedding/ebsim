package ghidra.features.bsim.embedding.engine;

import java.util.List;

/** Approval to download a specific set of pinned files. */
@FunctionalInterface
public interface DownloadConsent {
	DownloadConsent NEVER = (files, totalBytes) -> false;
	DownloadConsent ALLOW = (files, totalBytes) -> true;

	boolean confirm(List<ManifestFile> files, long totalBytes);
}
