package ghidra.features.bsim.embedding.store;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.IOException;
import java.util.function.Predicate;

public final class StoredFunctionTopMatchResolver implements AutoCloseable {

	private final LuceneEmbeddingIndex index;

	public StoredFunctionTopMatchResolver(LuceneEmbeddingIndex index) {
		this.index = index;
	}

	public StoredFunctionPreview resolve(BsimLikeFunction function, StoredFunctionSearchScope scope)
			throws IOException {
		return resolve(function, scope, null);
	}

	synchronized public StoredFunctionPreview resolve(BsimLikeFunction function,
			StoredFunctionSearchScope scope, Predicate<BsimLikeFunction> postFilter)
			throws IOException {
		if (index == null) {
			return new StoredFunctionPreview(function, null, 0.0);
		}
		return index.topMatchPreview(function, scope, postFilter);
	}

	@Override
	public synchronized void close() throws IOException {
		if (index != null) {
			index.close();
		}
	}
}
