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


import java.nio.file.Path;

public final class TreeSitterNativeLibrary {

	private TreeSitterNativeLibrary() {
	}

	static void configure(Path directory) {
		if (System.getProperty("tree-sitter-lib") == null) {
			System.setProperty("tree-sitter-lib",
				directory.toAbsolutePath().resolve("tree-sitter-lib").toString());
		}
	}
}
