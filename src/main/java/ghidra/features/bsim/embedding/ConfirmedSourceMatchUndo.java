package ghidra.features.bsim.embedding;

import ghidra.features.bsim.embedding.naming.*;

import ghidra.program.model.listing.Program;

record ConfirmedSourceMatchUndo(
	Program program,
	SourceMatchUndoBatch batch) {
}
