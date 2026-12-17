package ghidra.features.bsim.embedding.model;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Deterministic embedding provider used by unit tests.
 */
public final class FunctionHashEmbeddingProvider implements EmbeddingProvider {

	private final int dimension;

	public FunctionHashEmbeddingProvider(int dimension) {
		if (dimension < 1) {
			throw new IllegalArgumentException("dimension must be positive");
		}
		this.dimension = dimension;
	}

	@Override
	public EmbeddingVector embed(BsimLikeFunction function, EmbeddingPurpose purpose) {
		byte[] seed = canonicalPayload(function).getBytes(StandardCharsets.UTF_8);
		float[] values = new float[dimension];
		int offset = 0;
		int block = 0;
		while (offset < dimension) {
			byte[] digest = sha256(seed, block++);
			for (byte value : digest) {
				if (offset == dimension) {
					break;
				}
				values[offset++] = ((value & 0xff) / 127.5f) - 1.0f;
			}
		}
		return new EmbeddingVector(values).normalized();
	}

	private String canonicalPayload(BsimLikeFunction function) {
		return function.body();
	}

	private static byte[] sha256(byte[] seed, int block) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			digest.update(seed);
			digest.update((byte) (block >>> 24));
			digest.update((byte) (block >>> 16));
			digest.update((byte) (block >>> 8));
			digest.update((byte) block);
			return digest.digest();
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 is not available", e);
		}
	}
}
