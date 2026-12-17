package ghidra.features.bsim.embedding.identity;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;

import com.google.gson.*;

/**
 * Synthetic fingerprint manifests for tests: the published layout with seeded random unit vectors
 * in place of the model's probe vectors. Nothing here is derived from the model weights.
 */
public final class SyntheticManifest {

	static final String MODEL_ID = "BUSTA-IFCE-Qwen3-0.6B";

	private SyntheticManifest() {
	}

	/**
	 * A complete manifest in the published layout, compact (no whitespace), with
	 * {@link #vectors(long, int, int)} as the fingerprint vectors.
	 */
	public static String json(long seed, int probes, int dimension, double threshold) {
		return object(seed, probes, dimension, threshold).toString();
	}

	/** The manifest of {@link #json} as a mutable tree, for tests that break one rule. */
	static JsonObject object(long seed, int probes, int dimension, double threshold) {
		JsonObject model = new JsonObject();
		model.addProperty("id", MODEL_ID);
		model.addProperty("dimension", dimension);
		model.addProperty("pooling", "last");
		model.addProperty("normalize", true);
		model.addProperty("context_length", 32768);

		JsonObject file = new JsonObject();
		file.addProperty("name", MODEL_ID + "-Q8_0.gguf");
		file.addProperty("kind", "model");
		file.addProperty("format", "gguf");
		file.addProperty("quant", "Q8_0");
		file.addProperty("size", 639150848);
		file.addProperty("sha256", "0".repeat(64));
		file.add("os", JsonNull.INSTANCE);
		file.add("arch", JsonNull.INSTANCE);
		file.add("variant", JsonNull.INSTANCE);
		JsonArray files = new JsonArray();
		files.add(file);

		JsonArray probeArray = new JsonArray();
		for (int i = 0; i < probes; i++) {
			probeArray.add("int probe_" + i + "(int x) { return x + " + i + "; }");
		}
		JsonArray vectorArray = new JsonArray();
		for (float[] vector : vectors(seed, probes, dimension)) {
			JsonArray values = new JsonArray();
			for (float value : vector) {
				values.add(value);
			}
			vectorArray.add(values);
		}
		JsonObject fingerprint = new JsonObject();
		fingerprint.add("probes", probeArray);
		fingerprint.add("vectors", vectorArray);
		fingerprint.addProperty("threshold", threshold);

		JsonObject root = new JsonObject();
		root.addProperty("schema_version", 1);
		root.add("model", model);
		root.addProperty("llama_cpp_tag", "b12651");
		root.addProperty("gguf_version", "0.19.0");
		root.add("files", files);
		root.add("fingerprint", fingerprint);
		root.addProperty("default_model_file", MODEL_ID + "-Q8_0.gguf");
		return root;
	}

	/** {@code probes} seeded random unit vectors (Gaussian, normalized) of {@code dimension}. */
	static float[][] vectors(long seed, int probes, int dimension) {
		Random random = new Random(seed);
		float[][] vectors = new float[probes][dimension];
		for (float[] vector : vectors) {
			double[] values = new double[dimension];
			double norm = 0;
			for (int j = 0; j < dimension; j++) {
				values[j] = random.nextGaussian();
				norm += values[j] * values[j];
			}
			norm = Math.sqrt(norm);
			for (int j = 0; j < dimension; j++) {
				vector[j] = (float) (values[j] / norm);
			}
		}
		return vectors;
	}

	/** Writes {@code json} to {@code dir/manifest.json} and returns that path. */
	static Path write(Path dir, String json) {
		try {
			Files.createDirectories(dir);
			return Files.writeString(dir.resolve("manifest.json"), json, StandardCharsets.UTF_8);
		}
		catch (IOException e) {
			throw new UncheckedIOException(e);
		}
	}
}
