package ghidra.features.bsim.embedding.config;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.nio.file.Path;
import java.util.Objects;

public record EmbeddingDatabaseConfig(
	Path directory,
	String serverAddress,
	String modelId,
	int dimension) {

	public EmbeddingDatabaseConfig(Path directory, String serverAddress, int dimension) {
		this(directory, serverAddress, "", dimension);
	}

	public EmbeddingDatabaseConfig {
		directory = Objects.requireNonNull(directory, "directory").toAbsolutePath();
		serverAddress = Objects.requireNonNull(serverAddress, "serverAddress").trim();
		modelId = modelId == null ? "" : modelId.trim();
		if (serverAddress.isEmpty()) {
			throw new IllegalArgumentException("serverAddress must not be blank");
		}
		if (dimension < 1) {
			throw new IllegalArgumentException("dimension must be positive");
		}
		if (dimension > 1024) {
			throw new IllegalArgumentException("Lucene float vector dimensions must be <= 1024");
		}
	}
}
