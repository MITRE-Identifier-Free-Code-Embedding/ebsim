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


import java.util.List;

public record RenameApplyResult(
	int renamed,
	int unchanged,
	int failed,
	int stale,
	List<SourceMatchUndo> undoRecords) {
	public RenameApplyResult(int renamed, int unchanged, int failed,
			List<SourceMatchUndo> undoRecords) {
		this(renamed, unchanged, failed, 0, undoRecords);
	}

	public RenameApplyResult {
		undoRecords = List.copyOf(undoRecords);
	}
}
