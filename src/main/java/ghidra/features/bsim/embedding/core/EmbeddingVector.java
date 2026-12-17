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


import java.util.Arrays;

/**
 * Immutable dense float vector with cosine helpers.
 */
public final class EmbeddingVector {

	private final float[] values;

	public EmbeddingVector(float[] values) {
		if (values == null || values.length == 0) {
			throw new IllegalArgumentException("vector must not be empty");
		}
		this.values = values.clone();
		validateFinite(this.values);
	}

	public int dimension() {
		return values.length;
	}

	public float[] copyValues() {
		return values.clone();
	}

	public EmbeddingVector normalized() {
		double norm = 0;
		for (float value : values) {
			norm += value * value;
		}
		if (norm == 0) {
			throw new IllegalArgumentException("vector norm must not be zero");
		}
		float scale = (float) (1.0 / Math.sqrt(norm));
		float[] normalized = new float[values.length];
		for (int i = 0; i < values.length; i++) {
			normalized[i] = values[i] * scale;
		}
		return new EmbeddingVector(normalized);
	}

	public double cosineSimilarity(EmbeddingVector other) {
		if (dimension() != other.dimension()) {
			throw new IllegalArgumentException("vector dimensions differ");
		}
		double leftNorm = 0;
		double rightNorm = 0;
		double dot = 0;
		for (int i = 0; i < values.length; i++) {
			float left = values[i];
			float right = other.values[i];
			dot += left * right;
			leftNorm += left * left;
			rightNorm += right * right;
		}
		if (leftNorm == 0 || rightNorm == 0) {
			throw new IllegalArgumentException("vector norm must not be zero");
		}
		return dot / (Math.sqrt(leftNorm) * Math.sqrt(rightNorm));
	}

	public double dot(EmbeddingVector other) {
		if (dimension() != other.dimension()) {
			throw new IllegalArgumentException("vector dimensions differ");
		}
		double dot = 0;
		for (int i = 0; i < values.length; i++) {
			dot += values[i] * other.values[i];
		}
		return dot;
	}

	private static void validateFinite(float[] values) {
		for (float value : values) {
			if (!Float.isFinite(value)) {
				throw new IllegalArgumentException("vector values must be finite");
			}
		}
	}

	@Override
	public boolean equals(Object other) {
		if (!(other instanceof EmbeddingVector vector)) {
			return false;
		}
		return Arrays.equals(values, vector.values);
	}

	@Override
	public int hashCode() {
		return Arrays.hashCode(values);
	}
}
