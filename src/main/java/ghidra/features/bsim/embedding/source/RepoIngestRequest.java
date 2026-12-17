package ghidra.features.bsim.embedding.source;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.util.Objects;

public record RepoIngestRequest(
	EmbeddingDatabaseConfig config,
	RepoIngestSource source,
	long maxFileBytes) {

	public static final long DEFAULT_MAX_FILE_BYTES = 2L * 1024L * 1024L;

	public RepoIngestRequest(EmbeddingDatabaseConfig config, RepoIngestSource source) {
		this(config, source, DEFAULT_MAX_FILE_BYTES);
	}

	public RepoIngestRequest {
		config = Objects.requireNonNull(config, "config");
		source = Objects.requireNonNull(source, "source");
		if (maxFileBytes < 1) {
			throw new IllegalArgumentException("maxFileBytes must be positive");
		}
	}
}
