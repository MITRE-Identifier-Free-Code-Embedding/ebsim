package ghidra.features.bsim.embedding.store;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.EmbeddingVector;
import ghidra.features.bsim.embedding.core.FunctionOrigin;
import ghidra.features.bsim.embedding.identity.DatabaseIdentity;
import ghidra.features.bsim.embedding.identity.InputRule;
import ghidra.features.bsim.embedding.identity.RebuildScope;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/** {@link LuceneEmbeddingIndex} reads back every record {@link BsimLikeFunction} accepts. */
class LuceneEmbeddingIndexTest {

	private static final String MD5 = "0123456789abcdef0123456789abcdef";
	/** IDEOGRAPHIC SPACE: whitespace to {@link String#isBlank()}, kept by {@link String#trim()}. */
	private static final String U3000 = "\u3000";

	@TempDir
	Path tmp;

	@Test
	void indexBuildThatReadsTheOldInodeUsesCurrentVectorsAfterReplacement() throws Exception {
		var config = new EmbeddingDatabaseConfig(tmp.resolve("db"), "http://127.0.0.1:1", "m", 2);
		var store = LocalEmbeddingBsimStore.open(config);
		var function = new BsimLikeFunction(MD5, "a.bin", "x86:LE:64", "gcc", "f", 0x10,
			"int f(void) { return 1; }");
		var replacement = new EmbeddingVector(new float[] { 0f, 1f });
		store.addFunctions(List.of(function),
			(fn, purpose) -> new EmbeddingVector(new float[] { 1f, 0f }));
		Path source = config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
		long size = Files.size(source);
		var modified = Files.getLastModifiedTime(source);
		var swapped = new AtomicBoolean();
		var monitor = new TaskMonitorAdapter(true) {
			@Override
			public void setMessage(String message) {
				if (message.startsWith("Building vector index") && swapped.compareAndSet(false, true)) {
					assertDoesNotThrow(() -> {
						store.rebuildVectors((fn, purpose) -> replacement, RebuildScope.ALL_ROWS,
							DatabaseIdentity.published("new", InputRule.DEFAULT, 0.995, LocalDate.now()),
							TaskMonitor.DUMMY);
						assertEquals(size, Files.size(source));
						Files.setLastModifiedTime(source, modified);
					});
				}
			}
		};
		try (var resolver = store.createTopMatchResolver(monitor)) {
			assertTrue(swapped.get());
		}
		try (var index = LuceneEmbeddingIndex.open(config)) {
			assertEquals(1.0, replacement.cosineSimilarity(index.findVector(function.stableId())), 1e-6);
		}
	}

	@Test
	void bodyOfOnlyAUnicodeSpaceRoundTrips() throws Exception {
		BsimLikeFunction function =
			new BsimLikeFunction(MD5, "a.bin", "x86:LE:64", "gcc", "spaces", 0x10, U3000);
		assertRoundTrip(function);
	}

	@Test
	void requiredFieldsOfOnlyAUnicodeSpaceRoundTrip() throws Exception {
		BsimLikeFunction function = new BsimLikeFunction(MD5, U3000, U3000, "gcc", U3000, 0x20,
			"int f(void) {}", U3000, FunctionOrigin.GHIDRA_PSEUDO_C, "pseudo-c", "", "", "", "",
			"", 0, 0, 0, 0);
		assertRoundTrip(function);
	}

	private void assertRoundTrip(BsimLikeFunction function) throws Exception {
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(tmp.resolve("db"), "http://127.0.0.1:1", "m", 2);
		EmbeddingVector vector = new EmbeddingVector(new float[] { 0.6f, 0.8f });
		try (LuceneEmbeddingIndex.IndexBuildWriter writer =
			LuceneEmbeddingIndex.rebuildWriter(config)) {
			writer.add(function, vector);
			writer.commit("round-trip");
		}
		try (LuceneEmbeddingIndex index = LuceneEmbeddingIndex.open(config)) {
			assertEquals(function, index.findFunction(function.stableId()));
			List<VectorSearchHit> hits =
				index.search(vector, 5, StoredFunctionSearchScope.all(), "", null);
			assertEquals(1, hits.size());
			assertEquals(function, hits.get(0).function());
		}
	}
}
