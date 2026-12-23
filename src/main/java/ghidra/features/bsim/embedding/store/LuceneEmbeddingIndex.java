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


import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.function.Predicate;

import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore.FunctionsSnapshot;

import org.apache.lucene.document.*;
import org.apache.lucene.index.*;
import org.apache.lucene.search.*;
import org.apache.lucene.store.*;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class LuceneEmbeddingIndex implements AutoCloseable {

	private static final String INDEX_DIRECTORY = "lucene-hnsw-index";
	private static final String MANIFEST_FILE = "lucene-hnsw.properties";
	private static final String MANIFEST_VERSION = "2";
	private static final String BUILD_ID = "buildId";

	private static final String FIELD_VECTOR = "embedding";
	private static final String FIELD_VECTOR_BYTES = "vectorBytes";
	private static final String FIELD_STABLE_ID = "stableId";
	private static final String FIELD_ORIGIN = "origin";
	private static final String FIELD_EXECUTABLE_MD5 = "executableMd5";
	private static final String FIELD_EXECUTABLE_NAME = "executableName";
	private static final String FIELD_ARCHITECTURE = "architecture";
	private static final String FIELD_COMPILER = "compiler";
	private static final String FIELD_FUNCTION_NAME = "functionName";
	private static final String FIELD_ADDRESS = "address";
	private static final String FIELD_BODY = "body";
	private static final String FIELD_BODY_KIND = "bodyKind";
	private static final String FIELD_DISPLAY_BODY = "displayBody";
	private static final String FIELD_SOURCE_URI = "sourceUri";
	private static final String FIELD_REPOSITORY = "repository";
	private static final String FIELD_REFERENCE = "reference";
	private static final String FIELD_FILE_PATH = "filePath";
	private static final String FIELD_START_LINE = "startLine";
	private static final String FIELD_END_LINE = "endLine";
	private static final String FIELD_START_BYTE = "startByte";
	private static final String FIELD_END_BYTE = "endByte";
	private static final String FIELD_NAME_AUTHORITY = "nameAuthority";

	private final Directory directory;
	private final DirectoryReader reader;
	private final IndexSearcher searcher;
	private final int dimension;

	private LuceneEmbeddingIndex(Directory directory, DirectoryReader reader, int dimension) {
		this.directory = directory;
		this.reader = reader;
		this.searcher = new IndexSearcher(reader);
		this.dimension = dimension;
	}

	static Path indexPath(EmbeddingDatabaseConfig config) {
		return config.directory().resolve(INDEX_DIRECTORY);
	}

	static Path manifestPath(EmbeddingDatabaseConfig config) {
		return config.directory().resolve(MANIFEST_FILE);
	}

	static LuceneEmbeddingIndex openCurrent(EmbeddingDatabaseConfig config, Path sourceFile,
			FunctionsSnapshot source) throws IOException {
		Path manifest = manifestPath(config);
		if (!Files.isRegularFile(manifest) || !Files.isDirectory(indexPath(config))) {
			return null;
		}
		Properties properties = new Properties();
		try (Reader reader = Files.newBufferedReader(manifest, StandardCharsets.UTF_8)) {
			properties.load(reader);
		}
		catch (NoSuchFileException e) {
			return null; // A mutation invalidated the index.
		}
		if (!Integer.toString(config.dimension()).equals(properties.getProperty("dimension")) ||
			!Long.toString(source.size()).equals(properties.getProperty("sourceSize"))) {
			return null;
		}
		String version = properties.getProperty("version");
		String buildId = properties.getProperty(BUILD_ID);
		if (MANIFEST_VERSION.equals(version)) {
			if (buildId == null || !source.modified().toString().equals(properties.getProperty("sourceModified")) ||
				!source.fileKey().equals(properties.getProperty("sourceKey"))) {
				return null;
			}
		}
		else if (!"1".equals(version) ||
			!Long.toString(source.modified().toMillis()).equals(properties.getProperty("sourceModified"))) {
			return null;
		}
		LuceneEmbeddingIndex index;
		try {
			index = open(config);
		}
		catch (IndexNotFoundException e) {
			return null;
		}
		boolean accepted = false;
		try {
			accepted = Objects.equals(buildId, index.reader.getIndexCommit().getUserData().get(BUILD_ID)) &&
				source.equals(FunctionsSnapshot.read(sourceFile));
			return accepted ? index : null;
		}
		finally {
			if (!accepted) {
				index.close();
			}
		}
	}

	static IndexBuildWriter rebuildWriter(EmbeddingDatabaseConfig config) throws IOException {
		Files.createDirectories(indexPath(config));
		Directory directory = openDirectory(indexPath(config));
		try {
			IndexWriterConfig writerConfig = new IndexWriterConfig()
					.setOpenMode(IndexWriterConfig.OpenMode.CREATE)
					.setCommitOnClose(false)
					.setRAMBufferSizeMB(128.0);
			return new IndexBuildWriter(directory, new IndexWriter(directory, writerConfig));
		}
		catch (IOException | RuntimeException e) {
			directory.close();
			throw e;
		}
	}

	static void writeManifest(EmbeddingDatabaseConfig config, FunctionsSnapshot source,
			String buildId, int indexedCount) throws IOException {
		Properties properties = new Properties();
		properties.setProperty("version", MANIFEST_VERSION);
		properties.setProperty("dimension", Integer.toString(config.dimension()));
		properties.setProperty("sourceSize", Long.toString(source.size()));
		properties.setProperty("sourceModified", source.modified().toString());
		properties.setProperty("sourceKey", source.fileKey());
		properties.setProperty(BUILD_ID, buildId);
		properties.setProperty("indexedCount", Integer.toString(indexedCount));
		Path temp = config.directory().resolve(MANIFEST_FILE + "." + UUID.randomUUID() + ".tmp");
		try {
			try (Writer writer = Files.newBufferedWriter(temp, StandardCharsets.UTF_8,
				StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
				properties.store(writer, "Embedding BSim Lucene HNSW index");
			}
			LocalEmbeddingBsimStore.moveReplacing(temp, manifestPath(config));
		}
		finally {
			Files.deleteIfExists(temp);
		}
	}

	static void invalidate(EmbeddingDatabaseConfig config) throws IOException {
		Files.deleteIfExists(manifestPath(config));
	}

	static LuceneEmbeddingIndex open(EmbeddingDatabaseConfig config) throws IOException {
		Directory directory = openDirectory(indexPath(config));
		try {
			DirectoryReader reader = DirectoryReader.open(directory);
			return new LuceneEmbeddingIndex(directory, reader, config.dimension());
		}
		catch (IOException e) {
			directory.close();
			throw e;
		}
	}

	List<VectorSearchHit> search(EmbeddingVector queryVector, int maxMatches,
			StoredFunctionSearchScope scope, String excludedStableId,
			Predicate<BsimLikeFunction> postFilter) throws IOException {
		if (maxMatches < 1) {
			throw new IllegalArgumentException("maxMatches must be positive");
		}
		if (queryVector.dimension() != dimension) {
			throw new IllegalArgumentException("query vector dimension differs from index dimension");
		}
		int docCount = reader.numDocs();
		if (docCount == 0) {
			return List.of();
		}
		int wanted = maxMatches == Integer.MAX_VALUE ? docCount : Math.min(maxMatches, docCount);
		boolean needsPostFilter = postFilter != null;
		int k = needsPostFilter ? expandedSearchLimit(wanted, docCount) : wanted;
		Query filter = filterQuery(scope, excludedStableId);
		List<VectorSearchHit> hits = List.of();
		while (true) {
			hits = searchOnce(queryVector, k, filter, excludedStableId, scope, postFilter, wanted);
			if (hits.size() >= wanted || k >= docCount || !needsPostFilter) {
				return hits;
			}
			k = Math.min(docCount, Math.max(k + 1, k * 4));
		}
	}

	/** Exhaustively scores the normalized index vectors using the regular search score scale. */
	List<List<VectorSearchHit>> exactNameMatches(List<BsimLikeFunction> functions,
			List<EmbeddingVector> vectors, StoredFunctionSearchSpec spec, TaskMonitor monitor)
			throws IOException, CancelledException {
		List<ExactNameQuery> queries = new ArrayList<>(functions.size());
		for (int i = 0; i < functions.size(); i++) {
			if (vectors.get(i).dimension() != dimension) {
				throw new IllegalArgumentException("query vector dimension differs from index dimension");
			}
			queries.add(new ExactNameQuery(functions.get(i), vectors.get(i), spec.scope()));
		}
		monitor.initialize(reader.numDocs());
		monitor.setMessage("Scoring stored name sources");
		for (LeafReaderContext context : reader.leaves()) {
			LeafReader leaf = context.reader();
			FloatVectorValues values = leaf.getFloatVectorValues(FIELD_VECTOR);
			if (values == null) {
				continue;
			}
			var live = leaf.getLiveDocs();
			var documents = leaf.storedFields();
			var rows = values.iterator();
			for (int doc = rows.nextDoc(); doc != DocIdSetIterator.NO_MORE_DOCS; doc = rows.nextDoc()) {
				monitor.checkCancelled();
				if (live != null && !live.get(doc)) {
					continue;
				}
				BsimLikeFunction function = functionFromDocument(documents.document(doc));
				if (function.canProvideName() && spec.matches(function)) {
					float[] vector = values.vectorValue(rows.index());
					for (ExactNameQuery query : queries) {
						query.consider(function, vector);
					}
				}
				monitor.incrementProgress(1);
			}
		}
		return queries.stream().map(ExactNameQuery::hits).toList();
	}

	private static final class ExactNameQuery {
		private final String excludedStableId;
		private final Predicate<BsimLikeFunction> excludeSelf;
		private final float[] query;
		private VectorSearchHit winner;
		private VectorSearchHit runnerUp;

		ExactNameQuery(BsimLikeFunction function, EmbeddingVector vector,
				StoredFunctionSearchScope scope) {
			excludedStableId = function.stableId();
			excludeSelf = StoredFunctionSearchFilters.excludeSameFunctionIdentity(function, scope);
			query = vector.normalized().copyValues();
		}

		void consider(BsimLikeFunction source, float[] vector) {
			if (excludedStableId.equals(source.stableId()) ||
				(excludeSelf != null && !excludeSelf.test(source))) {
				return;
			}
			double score = clampScore(VectorSimilarityFunction.DOT_PRODUCT.compare(query, vector));
			if (winner == null) {
				winner = new VectorSearchHit(source, score);
			}
			else if (winner.function().sameStoredFunctionIdentity(source)) {
				if (score > winner.similarity()) {
					winner = new VectorSearchHit(source, score);
				}
			}
			else if (score > winner.similarity()) {
				runnerUp = winner;
				winner = new VectorSearchHit(source, score);
			}
			else if (runnerUp == null || score > runnerUp.similarity()) {
				runnerUp = new VectorSearchHit(source, score);
			}
		}

		List<VectorSearchHit> hits() {
			return runnerUp != null ? List.of(winner, runnerUp)
				: winner != null ? List.of(winner) : List.of();
		}
	}

	StoredFunctionPreview topMatchPreview(BsimLikeFunction function, StoredFunctionSearchScope scope,
			Predicate<BsimLikeFunction> postFilter) throws IOException {
		EmbeddingVector vector = findVector(function.stableId());
		if (vector == null) {
			return new StoredFunctionPreview(function, null, 0.0);
		}
		Predicate<BsimLikeFunction> effectivePostFilter =
			StoredFunctionSearchFilters.and(postFilter,
				StoredFunctionSearchFilters.excludeSameFunctionIdentity(function, scope));
		List<VectorSearchHit> hits =
			search(vector, 1, scope, function.stableId(), effectivePostFilter);
		if (hits.isEmpty()) {
			return new StoredFunctionPreview(function, null, 0.0);
		}
		VectorSearchHit hit = hits.get(0);
		return new StoredFunctionPreview(function, hit.function(), hit.similarity());
	}

	EmbeddingVector findVector(String stableId) throws IOException {
		Document document = findDocument(stableId);
		if (document == null) {
			return null;
		}
		return vectorFromDocument(document);
	}

	BsimLikeFunction findFunction(String stableId) throws IOException {
		Document document = findDocument(stableId);
		if (document == null) {
			return null;
		}
		return functionFromDocument(document);
	}

	@Override
	public void close() throws IOException {
		try {
			reader.close();
		}
		finally {
			directory.close();
		}
	}

	private List<VectorSearchHit> searchOnce(EmbeddingVector queryVector, int k, Query filter,
			String excludedStableId, StoredFunctionSearchScope scope,
			Predicate<BsimLikeFunction> postFilter, int maxMatches) throws IOException {
		Query query = new KnnFloatVectorQuery(FIELD_VECTOR, queryVector.normalized().copyValues(),
			k, filter);
		TopDocs topDocs = searcher.search(query, k);
		List<VectorSearchHit> hits = new ArrayList<>();
		for (ScoreDoc scoreDoc : topDocs.scoreDocs) {
			Document document = searcher.storedFields().document(scoreDoc.doc);
			BsimLikeFunction function = functionFromDocument(document);
			if (function.stableId().equals(excludedStableId)) {
				continue;
			}
			if (!scope.matches(function)) {
				continue;
			}
			if (postFilter != null && !postFilter.test(function)) {
				continue;
			}
			hits.add(new VectorSearchHit(function, clampScore(scoreDoc.score)));
			if (hits.size() >= maxMatches) {
				break;
			}
		}
		return hits;
	}

	private Document findDocument(String stableId) throws IOException {
		TopDocs topDocs = searcher.search(new TermQuery(new Term(FIELD_STABLE_ID, stableId)), 1);
		if (topDocs.scoreDocs.length == 0) {
			return null;
		}
		return searcher.storedFields().document(topDocs.scoreDocs[0].doc);
	}

	private static Query filterQuery(StoredFunctionSearchScope scope, String excludedStableId) {
		BooleanQuery.Builder builder = new BooleanQuery.Builder();
		boolean hasClause = false;
		if (scope.origin() != null) {
			builder.add(new TermQuery(new Term(FIELD_ORIGIN, scope.origin().name())),
				BooleanClause.Occur.FILTER);
			hasClause = true;
		}
		if (!scope.currentProgramExecutableMd5().isBlank()) {
			builder.add(new TermQuery(new Term(FIELD_EXECUTABLE_MD5,
				scope.currentProgramExecutableMd5())), BooleanClause.Occur.FILTER);
			hasClause = true;
		}
		if (!scope.excludedProgramExecutableMd5().isBlank()) {
			if (!hasClause) {
				builder.add(new MatchAllDocsQuery(), BooleanClause.Occur.FILTER);
			}
			builder.add(excludedCurrentProgramQuery(scope.excludedProgramExecutableMd5()),
				BooleanClause.Occur.MUST_NOT);
			hasClause = true;
		}
		if (excludedStableId != null && !excludedStableId.isBlank()) {
			if (!hasClause) {
				builder.add(new MatchAllDocsQuery(), BooleanClause.Occur.FILTER);
			}
			builder.add(new TermQuery(new Term(FIELD_STABLE_ID, excludedStableId)),
				BooleanClause.Occur.MUST_NOT);
			hasClause = true;
		}
		return hasClause ? builder.build() : null;
	}

	private static Query excludedCurrentProgramQuery(String executableMd5) {
		BooleanQuery.Builder builder = new BooleanQuery.Builder();
		builder.add(new TermQuery(new Term(FIELD_ORIGIN, FunctionOrigin.GHIDRA_PSEUDO_C.name())),
			BooleanClause.Occur.FILTER);
		builder.add(new TermQuery(new Term(FIELD_EXECUTABLE_MD5, executableMd5)),
			BooleanClause.Occur.FILTER);
		return builder.build();
	}

	private static Directory openDirectory(Path path) throws IOException {
		return new NIOFSDirectory(path);
	}

	private static int expandedSearchLimit(int wanted, int docCount) {
		long expanded = Math.max((long) wanted + 16L, (long) wanted * 8L);
		return (int) Math.max(1L, Math.min((long) docCount, expanded));
	}

	private static BsimLikeFunction functionFromDocument(Document document) {
		FunctionOrigin origin = FunctionOrigin.valueOf(require(document, FIELD_ORIGIN));
		String functionName = require(document, FIELD_FUNCTION_NAME);
		String nameAuthorityValue = value(document, FIELD_NAME_AUTHORITY);
		boolean nameAuthority = nameAuthorityValue.isBlank() ?
			NameAuthority.derivedForStoredRecord(origin, functionName) :
			"1".equals(nameAuthorityValue);
		return new BsimLikeFunction(
			require(document, FIELD_EXECUTABLE_MD5),
			require(document, FIELD_EXECUTABLE_NAME),
			require(document, FIELD_ARCHITECTURE),
			value(document, FIELD_COMPILER),
			functionName,
			Long.parseUnsignedLong(require(document, FIELD_ADDRESS), 16),
			require(document, FIELD_BODY),
			require(document, FIELD_STABLE_ID),
			origin,
			value(document, FIELD_BODY_KIND),
			value(document, FIELD_DISPLAY_BODY),
			value(document, FIELD_SOURCE_URI),
			value(document, FIELD_REPOSITORY),
			value(document, FIELD_REFERENCE),
			value(document, FIELD_FILE_PATH),
			parseInt(document, FIELD_START_LINE),
			parseInt(document, FIELD_END_LINE),
			parseInt(document, FIELD_START_BYTE),
			parseInt(document, FIELD_END_BYTE),
			nameAuthority);
	}

	private static EmbeddingVector vectorFromDocument(Document document) throws IOException {
		org.apache.lucene.util.BytesRef bytes = document.getBinaryValue(FIELD_VECTOR_BYTES);
		if (bytes == null || bytes.length == 0 || bytes.length % Float.BYTES != 0) {
			throw new IOException("Lucene record is missing a stored vector");
		}
		ByteBuffer buffer = ByteBuffer.wrap(bytes.bytes, bytes.offset, bytes.length)
				.order(ByteOrder.LITTLE_ENDIAN);
		float[] values = new float[bytes.length / Float.BYTES];
		for (int i = 0; i < values.length; i++) {
			values[i] = buffer.getFloat();
		}
		return new EmbeddingVector(values);
	}

	private static byte[] vectorToBytes(EmbeddingVector vector) {
		float[] values = vector.normalized().copyValues();
		ByteBuffer buffer = ByteBuffer.allocate(values.length * Float.BYTES)
				.order(ByteOrder.LITTLE_ENDIAN);
		for (float value : values) {
			buffer.putFloat(value);
		}
		return buffer.array();
	}

	private static Document documentFor(BsimLikeFunction function, EmbeddingVector vector) {
		Document document = new Document();
		document.add(new StringField(FIELD_STABLE_ID, function.stableId(), Field.Store.YES));
		document.add(new StringField(FIELD_ORIGIN, function.origin().name(), Field.Store.YES));
		document.add(new StringField(FIELD_EXECUTABLE_MD5, function.executableMd5(), Field.Store.YES));
		document.add(new StoredField(FIELD_EXECUTABLE_NAME, function.executableName()));
		document.add(new StoredField(FIELD_ARCHITECTURE, function.architecture()));
		document.add(new StoredField(FIELD_COMPILER, function.compiler()));
		document.add(new StoredField(FIELD_FUNCTION_NAME, function.functionName()));
		document.add(new StoredField(FIELD_ADDRESS, Long.toUnsignedString(function.address(), 16)));
		document.add(new StoredField(FIELD_BODY, function.body()));
		document.add(new StoredField(FIELD_BODY_KIND, function.bodyKind()));
		document.add(new StoredField(FIELD_DISPLAY_BODY, function.displayBody()));
		document.add(new StoredField(FIELD_SOURCE_URI, function.sourceUri()));
		document.add(new StoredField(FIELD_REPOSITORY, function.repository()));
		document.add(new StoredField(FIELD_REFERENCE, function.reference()));
		document.add(new StoredField(FIELD_FILE_PATH, function.filePath()));
		document.add(new StoredField(FIELD_START_LINE, Integer.toString(function.startLine())));
		document.add(new StoredField(FIELD_END_LINE, Integer.toString(function.endLine())));
		document.add(new StoredField(FIELD_START_BYTE, Integer.toString(function.startByte())));
		document.add(new StoredField(FIELD_END_BYTE, Integer.toString(function.endByte())));
		document.add(new StoredField(FIELD_NAME_AUTHORITY, function.canProvideName() ? "1" : "0"));
		document.add(new StoredField(FIELD_VECTOR_BYTES, vectorToBytes(vector)));
		document.add(new KnnFloatVectorField(FIELD_VECTOR, vector.normalized().copyValues(),
			VectorSimilarityFunction.DOT_PRODUCT));
		return document;
	}

	private static double clampScore(float score) {
		if (!Float.isFinite(score)) {
			return 0.0;
		}
		if (score < 0.0f) {
			return 0.0;
		}
		if (score > 1.0f) {
			return 1.0;
		}
		return score;
	}

	private static int parseInt(Document document, String field) {
		String value = value(document, field);
		return value.isBlank() ? 0 : Integer.parseInt(value);
	}

	/**
	 * A required field, refused only when {@link BsimLikeFunction} would refuse it (empty after
	 * {@link String#trim()}): a value of Unicode spaces such as U+3000 alone is a valid record.
	 */
	private static String require(Document document, String field) {
		String value = document.get(field);
		if (value == null || value.trim().isEmpty()) {
			throw new IllegalArgumentException("Lucene record is missing " + field);
		}
		return value;
	}

	private static String value(Document document, String field) {
		String value = document.get(field);
		return value == null ? "" : value;
	}

	static final class IndexBuildWriter implements AutoCloseable {
		private final Directory directory;
		private final IndexWriter writer;
		private int count;

		private IndexBuildWriter(Directory directory, IndexWriter writer) {
			this.directory = directory;
			this.writer = writer;
		}

		void add(BsimLikeFunction function, EmbeddingVector vector) throws IOException {
			writer.addDocument(documentFor(function, vector));
			count++;
		}

		int count() {
			return count;
		}

		void commit(String buildId) throws IOException {
			writer.setLiveCommitData(Map.of(BUILD_ID, buildId).entrySet());
			writer.commit();
		}

		@Override
		public void close() throws IOException {
			IOException thrown = null;
			try {
				writer.close();
			}
			catch (IOException e) {
				thrown = e;
			}
			try {
				directory.close();
			}
			catch (IOException e) {
				if (thrown != null) {
					thrown.addSuppressed(e);
				}
				else {
					thrown = e;
				}
			}
			if (thrown != null) {
				throw thrown;
			}
		}
	}
}
