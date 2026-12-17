package ghidra.features.bsim.embedding.engine;

import java.util.List;

/** An artifact in the shipped manifest, with any extra archives in unpacking order. */
public record ManifestFile(String name, Kind kind, String format, String quant, long size,
		String sha256, String os, String arch, String variant, List<String> parts) {

	public enum Kind { MODEL, SERVER, SERVER_PART }

	public ManifestFile {
		parts = List.copyOf(parts);
	}
}
