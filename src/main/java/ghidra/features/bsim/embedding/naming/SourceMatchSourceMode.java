package ghidra.features.bsim.embedding.naming;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


public enum SourceMatchSourceMode {
	ALL_NAME_SOURCES("All name sources") {
		@Override
		public StoredFunctionSearchSpec toSearchSpec(String currentProgramExecutableMd5) {
			return StoredFunctionSearchSpec.nameSourcesExceptCurrentProgramPseudoC(
				currentProgramExecutableMd5);
		}
	},
	SOURCE_REPOSITORIES("Source repositories only") {
		@Override
		public StoredFunctionSearchSpec toSearchSpec(String currentProgramExecutableMd5) {
			return StoredFunctionSearchSpec.sourceRepoNameSources();
		}
	},
	OTHER_BINARIES("Other binaries only") {
		@Override
		public StoredFunctionSearchSpec toSearchSpec(String currentProgramExecutableMd5) {
			return StoredFunctionSearchSpec.otherBinaryNameSources(currentProgramExecutableMd5);
		}
	};

	private final String label;

	SourceMatchSourceMode(String label) {
		this.label = label;
	}

	public abstract StoredFunctionSearchSpec toSearchSpec(String currentProgramExecutableMd5);

	public static SourceMatchSourceMode parse(String text) {
		if (text == null || text.isBlank()) {
			return ALL_NAME_SOURCES;
		}
		String normalized = text.trim().toLowerCase().replace('-', '_');
		return switch (normalized) {
			case "all", "all_name_sources", "name_sources" -> ALL_NAME_SOURCES;
			case "source", "source_repo", "source_repos", "source_repositories" ->
				SOURCE_REPOSITORIES;
			case "other_binary", "other_binaries", "binary", "binaries" -> OTHER_BINARIES;
			default -> throw new IllegalArgumentException("Unknown source mode: " + text);
		};
	}

	@Override
	public String toString() {
		return label;
	}
}
