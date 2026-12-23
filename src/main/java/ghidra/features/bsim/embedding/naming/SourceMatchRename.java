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


import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

public record SourceMatchRename(
	Function function,
	BsimLikeFunction queryFunction,
	BsimLikeFunction sourceMatch,
	double similarity,
	StoredFunctionReciprocity.Status mutualStatus,
	String newName,
	BsimLikeSimilarityNote runnerUp,
	ReviewedTarget reviewedTarget) {
	public SourceMatchRename(Function function, BsimLikeFunction queryFunction,
			BsimLikeFunction sourceMatch, double similarity, StoredFunctionReciprocity.Status mutualStatus,
			String newName) {
		this(function, queryFunction, sourceMatch, similarity, mutualStatus, newName, null, null);
	}

	public SourceMatchRename(Function function, BsimLikeFunction queryFunction,
			BsimLikeFunction sourceMatch, double similarity, StoredFunctionReciprocity.Status mutualStatus,
			String newName, BsimLikeSimilarityNote runnerUp) {
		this(function, queryFunction, sourceMatch, similarity, mutualStatus, newName, runnerUp, null);
	}

	public SourceMatchRename forReview(boolean overwriteExistingNames) {
		Symbol symbol = function.getSymbol();
		if (symbol == null) {
			return null;
		}
		SourceType sourceType = symbol.getSource();
		String name = function.getName();
		if ((!overwriteExistingNames && sourceType != SourceType.DEFAULT) ||
			!name.equals(queryFunction.functionName())) {
			return null;
		}
		var target = new ReviewedTarget(function.getEntryPoint(), symbol.getID(), name, sourceType,
			defaultThunks(function));
		return new SourceMatchRename(function, queryFunction, sourceMatch, similarity, mutualStatus,
			newName, runnerUp, target);
	}

	public record AffectedThunk(Address address, long symbolId, String name) {}

	private static List<AffectedThunk> defaultThunks(Function target) {
		var results = new ArrayList<AffectedThunk>();
		var parents = new ArrayDeque<Function>();
		var seen = new HashSet<Address>();
		seen.add(target.getEntryPoint());
		parents.add(target);
		while (!parents.isEmpty()) {
			Function parent = parents.removeFirst();
			Address[] addresses = parent.getFunctionThunkAddresses(false);
			if (addresses == null) {
				continue;
			}
			for (Address address : addresses) {
				if (!seen.add(address)) {
					continue;
				}
				Function thunk = parent.getProgram().getFunctionManager().getFunctionAt(address);
				Symbol symbol = thunk == null ? null : thunk.getSymbol();
				if (symbol != null && symbol.getSource() == SourceType.DEFAULT && !thunk.isExternal()) {
					results.add(new AffectedThunk(address, symbol.getID(), thunk.getName()));
					parents.addLast(thunk);
				}
			}
		}
		results.sort(Comparator.comparing(AffectedThunk::address));
		return List.copyOf(results);
	}

	public record ReviewedTarget(Address address, long symbolId, String oldName, SourceType sourceType,
			List<AffectedThunk> affectedThunks) {
		public ReviewedTarget {
			affectedThunks = List.copyOf(affectedThunks);
		}

		public ReviewedTarget(Address address, long symbolId, String oldName, SourceType sourceType) {
			this(address, symbolId, oldName, sourceType, List.of());
		}

		Function resolve(Program program) {
			Function current = program.getFunctionManager().getFunctionAt(address);
			Symbol symbol = current == null ? null : current.getSymbol();
			if (symbol == null || symbol.getID() != symbolId || symbol.getSource() != sourceType ||
				!oldName.equals(current.getName()) || !affectedThunks.equals(defaultThunks(current))) {
				return null;
			}
			return current;
		}
	}
}
