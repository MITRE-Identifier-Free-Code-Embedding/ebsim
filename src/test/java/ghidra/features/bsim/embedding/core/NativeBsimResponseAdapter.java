package ghidra.features.bsim.embedding.core;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.util.Date;

import ghidra.features.bsim.query.LSHException;
import ghidra.features.bsim.query.description.*;
import ghidra.features.bsim.query.protocol.*;

/**
 * Converts embedding search output into the native BSim nearest-response shape.
 */
public final class NativeBsimResponseAdapter {

	public ResponseNearest adapt(BsimLikeResponse source) throws LSHException {
		QueryNearest query = new QueryNearest();
		ResponseNearest response = new ResponseNearest(query);

		response.totalfunc = source.totalfunc();
		response.totalmatch = source.totalmatch();
		response.uniquematch = source.uniquematch();
		query.manage.setVersion((short) 0, (short) 0);
		response.manage.setVersion((short) 0, (short) 0);

		for (BsimLikeSimilarityResult result : source.result()) {
			FunctionDescription base = toFunctionDescription(query.manage, result.base());
			SimilarityResult similarityResult = new SimilarityResult(base);
			similarityResult.setTotalCount(result.totalcount());
			for (BsimLikeSimilarityNote note : result.notes()) {
				FunctionDescription match = toFunctionDescription(response.manage, note.function());
				similarityResult.addNote(match, note.similarity(), note.significance());
			}
			response.result.add(similarityResult);
		}
		return response;
	}

	private FunctionDescription toFunctionDescription(DescriptionManager manager,
			BsimLikeFunction function) throws LSHException {
		ExecutableRecord executable = manager.newExecutableRecord(function.executableMd5(),
			function.executableName(), function.compiler(), function.architecture(), new Date(0),
			null, null, null);
		return manager.newFunctionDescription(function.functionName(), function.address(), executable);
	}
}
