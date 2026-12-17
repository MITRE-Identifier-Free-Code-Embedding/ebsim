package ghidra.features.bsim.embedding;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.identity.DatabaseIdentity;
import ghidra.features.bsim.embedding.identity.IdentityReport;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;

import javax.swing.JOptionPane;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.features.bsim.query.protocol.ResponseNearest;
import ghidra.features.bsim.query.protocol.SimilarityNote;
import ghidra.features.bsim.query.protocol.SimilarityResult;

public final class EmbeddingBsimDatabaseTest {
	private static final IdentityReport UNCHECKED_IDENTITY = new IdentityReport(
		DatabaseIdentity.NEW_EMPTY, Optional.empty(), false, Optional.empty(), false, Optional.empty());

	public static void main(String[] args) {
		EmbeddingBsimDatabaseTest test = new EmbeddingBsimDatabaseTest();
		test.ingestAndQueryBothUseEmbeddingProvider();
		test.sameFunctionHashRanksFirstWithUnitSimilarity();
		test.responseAdapterPreservesBsimLikeShape();
		test.nativeResponseAdapterPreservesBsimShape();
		test.emptyDatabaseReturnsEmptyBsimLikeResponse();
		test.vectorDimensionMismatchIsRejected();
		test.projectDefaultDatabaseSpecRoundTrips();
		test.localStorePersistsAndSearchesRecords();
		test.localStoreQueriesByDataSourceScope();
		test.localStoreFiltersNameAuthoritativeRecords();
		test.localStoreFiltersNameSourcesOutsideCurrentProgram();
		test.localStoreFiltersExactDataSourceSpecs();
		test.localStoreCreateKeepsStoredModelForDifferentName();
		test.localStoreRemovesDataSourcesPersistently();
		test.localStoreSkipsAlreadyStoredFunctions();
		test.localStoreResumeIgnoresMalformedVectorRecords();
		test.localStoreQueriesSkipMalformedVectorRecords();
		test.storedFunctionReverseSearchRanksExistingVectors();
		test.localStoreSearchExcludesDuplicatePseudoCIdentity();
		test.localStoreSearchesHeterogeneousNonCurrentRecords();
		test.storedFunctionPreviewsTopMatchNames();
		test.storedFunctionReciprocityDetectsMutualTopMatches();
		test.functionCodeMetricsCountsCodeTokens();
		test.sourceMatchNameUtilitiesSanitizesSourceNames();
		test.sourceMatchRenamePlateCommentPreservesExistingComment();
		test.undoConfirmationOnlyAcceptsExplicitYes();
		test.similarRegionMatcherFindsHighConfidenceStructuralMatches();
		test.similarRegionMatcherCanReturnMoreThanThreeRegions();
		test.similarRegionMatcherUsesHighSignalStringAnchors();
		test.similarRegionMatcherUsesCallAndConstantAnchors();
		test.similarRegionMatcherSuppressesLowConfidenceMatches();
		test.modelServerProviderParsesDiscoveryResponses();
		test.sourceRepoServiceIngestsLocalCAndCppDefinitions();
		test.sourceScannerCountsOversizedFilesForPrimaryLanguage();
		test.sourceScanCacheRoundTripsCompletedScan();
		test.sourceScanCacheMissesIncompleteOrDifferentInputs();
		test.sourceScannerHandlesDeepParseTrees();
		test.sourceRepoServiceUsesGithubFetcher();
		test.githubFetcherUsesValidCachedDownload();
		test.githubFetcherRetriesTransientArchiveDownloadFailures();
		test.githubFetcherFallsBackToRawSourceTreeAfterArchiveFailures();
		test.sourceRepoServiceIngestsLocalGitRepository();
		test.sourceRepoServiceIngestsBareLocalGitMirror();
		test.localStoreReadsV1Records();
		test.localStoreReadsV2NameAuthorityByPattern();
		test.headlessArgumentsParseExplicitFlags();
		test.headlessArgumentsRejectInvalidInputs();
		test.headlessResultWriterEmitsSearchJsonlWithoutBodiesByDefault();
		test.headlessResultWriterIncludesBodiesAndRootCauseErrors();
		System.out.println("EmbeddingBsimDatabaseTest: all tests passed");
	}

	private void ingestAndQueryBothUseEmbeddingProvider() {
		CountingEmbeddingProvider provider =
			new CountingEmbeddingProvider(new FunctionHashEmbeddingProvider(32));
		EmbeddingBsimDatabase database =
			new EmbeddingBsimDatabase(provider, new InMemoryVectorIndex());
		database.ingest(List.of(function("target", 0x1000, "return arg + 1;")));
		database.query(List.of(function("query", 0x2000, "return arg + 1;")), 1);
		assertEquals(1, provider.count(EmbeddingPurpose.INGEST), "ingest embedding count");
		assertEquals(1, provider.count(EmbeddingPurpose.QUERY), "query embedding count");
	}

	private void sameFunctionHashRanksFirstWithUnitSimilarity() {
		EmbeddingBsimDatabase database = new EmbeddingBsimDatabase(
			new FunctionHashEmbeddingProvider(64), new InMemoryVectorIndex());
		BsimLikeFunction same = function("same", 0x1000, "if (x == 0) return 1; return x + 7;");
		BsimLikeFunction different = function("different", 0x1100, "while (x > 0) x--; return x;");
		database.ingest(List.of(different, same));
		BsimLikeResponse response =
			database.query(List.of(function("query", 0x2000, same.body())), 2);
		BsimLikeSimilarityNote first = response.result().get(0).notes().get(0);
		assertEquals(same.stableId(), first.function().stableId(), "top match id");
		assertClose(1.0, first.similarity(), 0.0000001, "top match similarity");
	}

	private void responseAdapterPreservesBsimLikeShape() {
		EmbeddingBsimDatabase database = new EmbeddingBsimDatabase(
			new FunctionHashEmbeddingProvider(32), new InMemoryVectorIndex());
		BsimLikeFunction targetA = function("targetA", 0x1000, "return a * 3;");
		BsimLikeFunction targetB = function("targetB", 0x1100, "return b - 5;");
		BsimLikeFunction queryA = function("queryA", 0x2000, targetA.body());
		BsimLikeFunction queryB = function("queryB", 0x2100, targetB.body());
		database.ingest(List.of(targetA, targetB));
		BsimLikeResponse response = database.query(List.of(queryA, queryB), 1);

		assertEquals(2, response.totalfunc(), "total functions");
		assertEquals(2, response.totalmatch(), "total matches");
		assertEquals(2, response.uniquematch(), "unique matches");
		assertEquals(2, response.result().size(), "similarity result count");

		for (int i = 0; i < response.result().size(); i++) {
			BsimLikeSimilarityResult result = response.result().get(i);
			BsimLikeFunction expectedBase = i == 0 ? queryA : queryB;
			assertEquals(expectedBase.stableId(), result.base().stableId(), "base function id");
			assertEquals(1, result.totalcount(), "result total count");
			assertEquals(1, result.notes().size(), "result note count");
			BsimLikeSimilarityNote note = result.notes().get(0);
			assertTrue(note.similarity() >= 0.0 && note.similarity() <= 1.0,
				"similarity must be bounded");
			assertEquals(note.similarity(), note.significance(), "placeholder significance");
		}
	}

	private void emptyDatabaseReturnsEmptyBsimLikeResponse() {
		EmbeddingBsimDatabase database = new EmbeddingBsimDatabase(
			new FunctionHashEmbeddingProvider(32), new InMemoryVectorIndex());
		BsimLikeResponse response =
			database.query(List.of(function("query", 0x2000, "return 0;")), 10);
		assertEquals(1, response.totalfunc(), "total functions");
		assertEquals(0, response.totalmatch(), "total matches");
		assertEquals(0, response.uniquematch(), "unique matches");
		assertEquals(1, response.result().size(), "result count");
		assertEquals(0, response.result().get(0).notes().size(), "note count");
	}

	private void nativeResponseAdapterPreservesBsimShape() {
		EmbeddingBsimDatabase database = new EmbeddingBsimDatabase(
			new FunctionHashEmbeddingProvider(32), new InMemoryVectorIndex());
		BsimLikeFunction target = function("target", 0x1000, "return a * 3;");
		BsimLikeFunction query = function("query", 0x2000, target.body());
		database.ingest(List.of(target));
		BsimLikeResponse bsimLikeResponse = database.query(List.of(query), 1);
		try {
			ResponseNearest nativeResponse = new NativeBsimResponseAdapter().adapt(bsimLikeResponse);
			assertEquals(1, nativeResponse.totalfunc, "native total functions");
			assertEquals(1, nativeResponse.totalmatch, "native total matches");
			assertEquals(1, nativeResponse.uniquematch, "native unique matches");
			assertEquals(1, nativeResponse.result.size(), "native result count");
			SimilarityResult result = nativeResponse.result.get(0);
			assertEquals(query.functionName(), result.getBase().getFunctionName(), "native base");
			SimilarityNote note = result.iterator().next();
			assertEquals(target.functionName(), note.getFunctionDescription().getFunctionName(),
				"native match");
			assertClose(1.0, note.getSimilarity(), 0.0000001, "native similarity");
		}
		catch (Exception e) {
			throw new AssertionError("native response adapter failed", e);
		}
	}

	private void vectorDimensionMismatchIsRejected() {
		InMemoryVectorIndex index = new InMemoryVectorIndex();
		index.add(new IndexedFunction(function("target", 0x1000, "return 0;"),
			new EmbeddingVector(new float[] { 1.0f, 0.0f }).normalized()));
		assertThrows(IllegalArgumentException.class,
			() -> index.search(new EmbeddingVector(new float[] { 1.0f, 0.0f, 0.0f }), 1),
			"query vector dimension differs from index dimension");
	}

	private void projectDefaultDatabaseSpecRoundTrips() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-db");
			Path specFile = Files.createTempDirectory("embedding-bsim-project")
					.resolve("sample" + ProjectDefaultDatabaseSpec.FILE_SUFFIX);
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000/v1/models",
					"test-model", 64);

			ProjectDefaultDatabaseSpec.fromConfig(specFile, config).save();
			ProjectDefaultDatabaseSpec loaded = ProjectDefaultDatabaseSpec.load(specFile);

			assertEquals(directory.toAbsolutePath(), loaded.databaseDirectory(),
				"project default database directory");
			assertEquals(config.serverAddress(), loaded.serverAddress(),
				"project default server address");
			assertEquals(config.modelId(), loaded.modelId(), "project default model id");
			assertEquals(config.dimension(), loaded.dimension(), "project default dimension");
			assertTrue(loaded.matches(config), "project default should match saved config");
			assertTrue(!loaded.matches(new EmbeddingDatabaseConfig(directory,
				"http://localhost:8000/v1/models", "other-model", 64)),
				"project default should detect model drift");
		}
		catch (IOException e) {
			throw new AssertionError("project default database spec round trip failed", e);
		}
	}

	private void localStorePersistsAndSearchesRecords() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			BsimLikeFunction target = function("persistedTarget", 0x3000, "return x ^ 0x55;");
			LocalEmbeddingBsimStore.open(config).addFunctions(List.of(target),
				new FunctionHashEmbeddingProvider(config.dimension()));

			BsimLikeResponse response = LocalEmbeddingBsimStore.open(config)
					.query(List.of(function("persistedQuery", 0x4000, target.body())),
						new FunctionHashEmbeddingProvider(config.dimension()), 1);
			assertEquals(1, response.totalfunc(), "persisted total functions");
			assertEquals(1, response.totalmatch(), "persisted total matches");
			assertEquals(target.stableId(), response.result().get(0).notes().get(0).function().stableId(),
				"persisted top match");
		}
		catch (Exception e) {
			throw new AssertionError("local store persistence failed", e);
		}
	}

	private void localStoreQueriesByDataSourceScope() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-scope-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			String sharedPayload = "return shared + 1;";
			BsimLikeFunction source = sourceFunction("src/add.c", 20, sharedPayload);
			BsimLikeFunction pseudo = function("FUN_3000", 0x3000, sharedPayload);
			LocalEmbeddingBsimStore.open(config).addFunctions(List.of(source, pseudo),
				new FunctionHashEmbeddingProvider(config.dimension()));

			LinkedHashMap<String, StoredFunctionSearchScope> scopes = new LinkedHashMap<>();
			scopes.put("All records", StoredFunctionSearchScope.all());
			scopes.put("Source repo", StoredFunctionSearchScope.sourceRepo());
			scopes.put("Ghidra pseudo-C", StoredFunctionSearchScope.pseudoC());
			CountingEmbeddingProvider provider =
				new CountingEmbeddingProvider(new FunctionHashEmbeddingProvider(config.dimension()));

			LinkedHashMap<String, BsimLikeResponse> responses = LocalEmbeddingBsimStore.open(config)
					.queryByScopes(List.of(function("scopeQuery", 0x4000, sharedPayload)), provider,
						10, scopes, TaskMonitor.DUMMY);

			assertEquals(1, provider.count(EmbeddingPurpose.QUERY),
				"scoped query should embed the query once");
			assertEquals(3, responses.size(), "scoped response count");
			assertTrue(responses.get("Source repo").result().get(0).notes().stream()
					.allMatch(note -> note.function().origin() == FunctionOrigin.SOURCE_REPO),
				"source scope should only return source records");
			assertTrue(responses.get("Ghidra pseudo-C").result().get(0).notes().stream()
					.allMatch(note -> note.function().origin() == FunctionOrigin.GHIDRA_PSEUDO_C),
				"pseudo-C scope should only return pseudo-C records");
		}
		catch (Exception e) {
			throw new AssertionError("local store scoped query failed", e);
		}
	}

	private void localStoreFiltersNameAuthoritativeRecords() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-name-authority-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			String sharedPayload = "int body(int x) { return (x ^ 0x55) + 7; }";
			BsimLikeFunction defaultPseudo =
				function("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "default.exe", "FUN_001000",
					0x1000, sharedPayload);
			BsimLikeFunction namedPseudo =
				function("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "named.exe", "decode_packet",
					0x2000, sharedPayload);
			BsimLikeFunction source = sourceFunction("src/decode.c", 32, sharedPayload);
			FunctionHashEmbeddingProvider provider =
				new FunctionHashEmbeddingProvider(config.dimension());
			LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(defaultPseudo, namedPseudo, source), provider);

			assertTrue(!defaultPseudo.canProvideName(),
				"default pseudo-C names should be search-only");
			assertTrue(namedPseudo.canProvideName(),
				"meaningful stored pseudo-C names should be name sources");
			assertTrue(source.canProvideName(), "source names should be name sources");

			BsimLikeResponse response = LocalEmbeddingBsimStore.open(config)
					.query(List.of(function("query", 0x7000, sharedPayload)), provider, 10,
						StoredFunctionSearchSpec.nameSources(), TaskMonitor.DUMMY);
			List<BsimLikeFunction> matches = response.result().get(0).notes().stream()
					.map(BsimLikeSimilarityNote::function)
					.toList();
			assertTrue(matches.stream()
					.noneMatch(match -> match.stableId().equals(defaultPseudo.stableId())),
				"name-source search should exclude anonymous pseudo-C names");
			assertTrue(matches.stream()
					.anyMatch(match -> match.stableId().equals(namedPseudo.stableId())),
				"name-source search should include named pseudo-C records");
			assertTrue(matches.stream()
					.anyMatch(match -> match.stableId().equals(source.stableId())),
				"name-source search should include source records");

			List<EmbeddingDataSource> sources =
				LocalEmbeddingBsimStore.open(config).listDataSources(TaskMonitor.DUMMY);
			EmbeddingDataSource defaultSource = sources.stream()
					.filter(dataSource -> dataSource.executableMd5()
							.equals(defaultPseudo.executableMd5()))
					.findFirst()
					.orElseThrow();
			assertEquals(0, defaultSource.nameAuthorityCount(),
				"default pseudo-C data source should report zero name sources");
		}
		catch (Exception e) {
			throw new AssertionError("name authority filtering failed", e);
		}
	}

	private void localStoreFiltersNameSourcesOutsideCurrentProgram() {
		try {
			Path directory =
				Files.createTempDirectory("embedding-bsim-name-source-non-current-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			String currentMd5 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
			String otherMd5 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
			String sharedPayload = "int decode(int x) { return (x ^ 0x55) + 7; }";
			BsimLikeFunction current =
				function(currentMd5, "current.exe", "FUN_1000", 0x1000, sharedPayload);
			BsimLikeFunction currentNamed =
				function(currentMd5, "current.exe", "current_known", 0x1100, sharedPayload);
			BsimLikeFunction otherDefault =
				function(otherMd5, "other.exe", "FUN_2000", 0x2000, sharedPayload);
			BsimLikeFunction otherNamed =
				function(otherMd5, "other.exe", "known_decode", 0x2100, sharedPayload);
			BsimLikeFunction source =
				sourceFunction("example/source", "main", "src/decode.c", 32,
					"decode_packet", sharedPayload);
			FunctionHashEmbeddingProvider provider =
				new FunctionHashEmbeddingProvider(config.dimension());
			LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(current, currentNamed, otherDefault, otherNamed, source),
						provider);

			BsimLikeResponse response = LocalEmbeddingBsimStore.open(config)
					.query(List.of(current), provider, 10,
						StoredFunctionSearchSpec.nameSourcesExceptCurrentProgramPseudoC(currentMd5),
						TaskMonitor.DUMMY);
			List<BsimLikeFunction> matches = response.result().get(0).notes().stream()
					.map(BsimLikeSimilarityNote::function)
					.toList();

			assertTrue(matches.stream()
					.noneMatch(match -> match.origin() == FunctionOrigin.GHIDRA_PSEUDO_C &&
						match.executableMd5().equals(currentMd5)),
				"name-source non-current search should exclude current-program pseudo-C");
			assertTrue(matches.stream()
					.noneMatch(match -> match.stableId().equals(otherDefault.stableId())),
				"name-source non-current search should exclude anonymous other-binary names");
			assertTrue(matches.stream()
					.anyMatch(match -> match.stableId().equals(otherNamed.stableId())),
				"name-source non-current search should include named other binaries");
			assertTrue(matches.stream()
					.anyMatch(match -> match.stableId().equals(source.stableId())),
				"name-source non-current search should include source records");
		}
		catch (Exception e) {
			throw new AssertionError("non-current name source filtering failed", e);
		}
	}

	private void localStoreFiltersExactDataSourceSpecs() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-data-source-spec-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			String sharedPayload = "int parse(int x) { return (x * 3) ^ 0x42; }";
			BsimLikeFunction repoA =
				sourceFunction("example/repo-a", "v1", "src/parse.c", 12,
					"parse_a", sharedPayload);
			BsimLikeFunction repoB =
				sourceFunction("example/repo-b", "v1", "src/parse.c", 12,
					"parse_b", sharedPayload);
			BsimLikeFunction pseudo =
				function("cccccccccccccccccccccccccccccccc", "binary.exe", "known_parse",
					0x3000, sharedPayload);
			FunctionHashEmbeddingProvider provider =
				new FunctionHashEmbeddingProvider(config.dimension());
			LocalEmbeddingBsimStore.open(config).addFunctions(List.of(repoA, repoB, pseudo),
				provider);

			EmbeddingDataSource repoADataSource = LocalEmbeddingBsimStore.open(config)
					.listDataSources(TaskMonitor.DUMMY)
					.stream()
					.filter(source -> "example/repo-a".equals(source.repository()))
					.findFirst()
					.orElseThrow();
			BsimLikeResponse response = LocalEmbeddingBsimStore.open(config)
					.query(List.of(function("query", 0x7000, sharedPayload)), provider, 10,
						StoredFunctionSearchSpec.forDataSource(repoADataSource), TaskMonitor.DUMMY);
			List<BsimLikeFunction> matches = response.result().get(0).notes().stream()
					.map(BsimLikeSimilarityNote::function)
					.toList();

			assertEquals(1, matches.size(), "exact data-source result count");
			assertEquals(repoA.stableId(), matches.get(0).stableId(),
				"exact data-source match");
			assertTrue(repoADataSource.matches(matches.get(0)),
				"exact data-source predicate should match returned function");
		}
		catch (Exception e) {
			throw new AssertionError("exact data-source search filtering failed", e);
		}
	}

	private void localStoreCreateKeepsStoredModelForDifferentName() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-model-guard-test");
			EmbeddingDatabaseConfig original =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", "model-a", 32);
			LocalEmbeddingBsimStore.create(original);

			// Another listed name is a connection detail (an alias, a gateway name): the
			// fingerprint decides, so create accepts it and keeps the stored name.
			LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(directory,
				"http://localhost:9000", "model-b", 32));
			try {
				LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(directory,
					"http://localhost:9000", "model-a", 64));
				throw new AssertionError("existing database dimension mismatch should be rejected");
			}
			catch (IOException expected) {
				assertTrue(expected.getMessage().contains("dimension"),
					"dimension mismatch error should be explicit");
			}

			Properties properties = new Properties();
			try (var reader = Files.newBufferedReader(directory.resolve("embedding-bsim.properties"),
				StandardCharsets.UTF_8)) {
				properties.load(reader);
			}
			assertEquals("model-a", properties.getProperty("modelId"),
				"create with another name should keep the stored model id");
			assertEquals("32", properties.getProperty("dimension"),
				"rejected create should preserve dimension");
		}
		catch (Exception e) {
			throw new AssertionError("local store model name handling failed", e);
		}
	}

	private void localStoreRemovesDataSourcesPersistently() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-remove-source-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			BsimLikeFunction pseudoA = function("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"first.exe", "FUN_A", 0x3000, "return x + 1;");
			BsimLikeFunction pseudoB = function("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"first.exe", "FUN_B", 0x3010, "return x + 2;");
			BsimLikeFunction source = sourceFunction("src/add.c", 20, "return x + 1;");
			FunctionHashEmbeddingProvider provider =
				new FunctionHashEmbeddingProvider(config.dimension());
			LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(pseudoA, pseudoB, source), provider);

			List<EmbeddingDataSource> sources =
				LocalEmbeddingBsimStore.open(config).listDataSources(TaskMonitor.DUMMY);
			EmbeddingDataSource programSource = sources.stream()
					.filter(sourceInfo -> sourceInfo.origin() == FunctionOrigin.GHIDRA_PSEUDO_C)
					.findFirst()
					.orElseThrow();
			EmbeddingDataSource repoSource = sources.stream()
					.filter(sourceInfo -> sourceInfo.origin() == FunctionOrigin.SOURCE_REPO)
					.findFirst()
					.orElseThrow();

			assertEquals(2, programSource.functionCount(), "program source function count");
			assertEquals(1, repoSource.functionCount(), "repo source function count");
			assertEquals(2, LocalEmbeddingBsimStore.open(config)
					.removeDataSource(programSource, TaskMonitor.DUMMY),
				"removed program function count");
			List<BsimLikeFunction> afterProgramRemove =
				LocalEmbeddingBsimStore.open(config).listFunctions();
			assertEquals(1, afterProgramRemove.size(), "remaining function count");
			assertEquals(FunctionOrigin.SOURCE_REPO, afterProgramRemove.get(0).origin(),
				"source record should remain");

			assertEquals(1, LocalEmbeddingBsimStore.open(config)
					.removeDataSource(repoSource, TaskMonitor.DUMMY),
				"removed repo function count");
			assertEquals(0, LocalEmbeddingBsimStore.open(config).listFunctions().size(),
				"all records removed");
			assertEquals(2, LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(pseudoA, source), provider),
				"removed records should be ingestible again");
		}
		catch (Exception e) {
			throw new AssertionError("local store data source removal failed", e);
		}
	}

	private void localStoreSkipsAlreadyStoredFunctions() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-skip-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			BsimLikeFunction target = function("persistedTarget", 0x3000, "return x ^ 0x55;");
			CountingEmbeddingProvider provider =
				new CountingEmbeddingProvider(new FunctionHashEmbeddingProvider(config.dimension()));

			int first = LocalEmbeddingBsimStore.open(config).addFunctions(List.of(target), provider);
			int second = LocalEmbeddingBsimStore.open(config).addFunctions(List.of(target), provider);

			assertEquals(1, first, "first ingest count");
			assertEquals(0, second, "second ingest should skip existing record");
			assertEquals(1, provider.count(EmbeddingPurpose.INGEST), "duplicate ingest embeddings");
			assertEquals(1, LocalEmbeddingBsimStore.open(config).listFunctions().size(),
				"deduplicated store size");
		}
		catch (Exception e) {
			throw new AssertionError("local store skip failed", e);
		}
	}

	private void localStoreResumeIgnoresMalformedVectorRecords() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-malformed-resume-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			BsimLikeFunction existing = function("existing", 0x3000, "return x ^ 0x55;");
			BsimLikeFunction malformed = function("malformed", 0x3100, "return x + 7;");
			CountingEmbeddingProvider provider =
				new CountingEmbeddingProvider(new FunctionHashEmbeddingProvider(config.dimension()));
			LocalEmbeddingBsimStore.open(config).addFunctions(List.of(existing), provider);
			Files.writeString(directory.resolve("functions.tsv"),
				formatV2(malformed, "1" + "0".repeat(512)) + "\n",
				StandardCharsets.UTF_8, StandardOpenOption.APPEND);

			int written = LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(existing, malformed), provider);

			assertEquals(1, written, "malformed existing vector should be re-embedded");
			assertEquals(2, provider.count(EmbeddingPurpose.INGEST),
				"resume should not parse malformed vector as existing");
		}
		catch (Exception e) {
			throw new AssertionError("malformed resume handling failed", e);
		}
	}

	private void localStoreQueriesSkipMalformedVectorRecords() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-malformed-query-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			BsimLikeFunction valid = function("valid", 0x3000, "return x ^ 0x55;");
			BsimLikeFunction malformed = function("malformed", 0x3100, "return x + 7;");
			LocalEmbeddingBsimStore.open(config).addFunctions(List.of(valid),
				new FunctionHashEmbeddingProvider(config.dimension()));
			Files.writeString(directory.resolve("functions.tsv"),
				formatV2(malformed, "not-a-float") + "\n",
				StandardCharsets.UTF_8, StandardOpenOption.APPEND);

			List<BsimLikeFunction> functions = LocalEmbeddingBsimStore.open(config).listFunctions();

			assertEquals(1, functions.size(), "malformed vector record should be skipped");
			assertEquals(valid.stableId(), functions.get(0).stableId(), "valid record remains");
		}
		catch (Exception e) {
			throw new AssertionError("malformed query handling failed", e);
		}
	}

	private void storedFunctionReverseSearchRanksExistingVectors() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-reverse-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			String sharedPayload = "return a + b;";
			BsimLikeFunction source =
				sourceFunction("src/main.c", 10, sharedPayload);
			BsimLikeFunction pseudo = function("FUN_1000", 0x1000, sharedPayload);
			BsimLikeFunction unrelated = function("FUN_2000", 0x2000,
				"int FUN_2000(int x) {\n  while (x > 0) x--;\n  return x;\n}\n");
			LocalEmbeddingBsimStore.open(config).addFunctions(List.of(source, unrelated, pseudo),
				new FunctionHashEmbeddingProvider(config.dimension()));

			BsimLikeResponse response = LocalEmbeddingBsimStore.open(config)
					.queryStoredFunction(source.stableId(), Integer.MAX_VALUE,
						function -> function.origin() == FunctionOrigin.GHIDRA_PSEUDO_C,
						TaskMonitor.DUMMY);

			assertEquals(1, response.totalfunc(), "reverse search query count");
			assertEquals(2, response.totalmatch(), "reverse search match count");
			assertEquals(source.stableId(), response.result().get(0).base().stableId(),
				"reverse search base");
			assertEquals(FunctionOrigin.GHIDRA_PSEUDO_C,
				response.result().get(0).notes().get(0).function().origin(),
				"reverse search top origin");
			assertEquals(pseudo.stableId(),
				response.result().get(0).notes().get(0).function().stableId(),
				"reverse search top match");
			assertClose(1.0, response.result().get(0).notes().get(0).similarity(), 0.0000001,
				"reverse search top similarity");
			assertTrue(response.result().get(0).notes().stream()
					.noneMatch(note -> note.function().stableId().equals(source.stableId())),
				"reverse search should exclude the query record");

			BsimLikeResponse sourceResponse = LocalEmbeddingBsimStore.open(config)
					.queryStoredFunction(pseudo.stableId(), Integer.MAX_VALUE,
						StoredFunctionSearchScope.sourceRepo(), TaskMonitor.DUMMY);
			assertEquals(1, sourceResponse.totalmatch(), "binary-to-source match count");
			assertEquals(source.stableId(),
				sourceResponse.result().get(0).notes().get(0).function().stableId(),
				"binary-to-source top match");
		}
		catch (Exception e) {
			throw new AssertionError("stored reverse search failed", e);
		}
	}

	private void localStoreSearchExcludesDuplicatePseudoCIdentity() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-duplicate-pseudo-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			String md5 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
			String body = "int renamed(int x) { return x + 7; }";
			BsimLikeFunction staleName =
				function(md5, "sample.exe", "FUN_1000", 0x1000, body);
			BsimLikeFunction currentName =
				function(md5, "sample.exe", "renamed", 0x1000, body);
			BsimLikeFunction other =
				function(md5, "sample.exe", "FUN_2000", 0x2000,
					"int FUN_2000(int x) { return x - 3; }");
			FunctionHashEmbeddingProvider provider =
				new FunctionHashEmbeddingProvider(config.dimension());
			LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(staleName, currentName, other), provider);

			BsimLikeResponse searchResponse = LocalEmbeddingBsimStore.open(config)
					.query(List.of(currentName), provider, 10, StoredFunctionSearchScope.pseudoC(),
						TaskMonitor.DUMMY);
			List<BsimLikeSimilarityNote> searchNotes =
				searchResponse.result().get(0).notes();
			assertTrue(searchNotes.stream()
					.noneMatch(note -> currentName.sameStoredFunctionIdentity(note.function())),
				"current-function search should exclude stored self and stale same-address pseudo-C");
			assertTrue(searchNotes.stream()
					.anyMatch(note -> note.function().stableId().equals(other.stableId())),
				"current-function search should still return other pseudo-C candidates");

			BsimLikeResponse reverseResponse = LocalEmbeddingBsimStore.open(config)
					.queryStoredFunction(currentName.stableId(), 10,
						StoredFunctionSearchScope.pseudoC(), TaskMonitor.DUMMY);
			List<BsimLikeSimilarityNote> reverseNotes =
				reverseResponse.result().get(0).notes();
			assertTrue(reverseNotes.stream()
					.noneMatch(note -> currentName.sameStoredFunctionIdentity(note.function())),
				"stored reverse search should exclude stale same-address pseudo-C");
			assertTrue(reverseNotes.stream()
					.anyMatch(note -> note.function().stableId().equals(other.stableId())),
				"stored reverse search should still return other pseudo-C candidates");

			List<StoredFunctionPreview> previews = LocalEmbeddingBsimStore.open(config)
					.previewTopMatches(function -> function.origin() == FunctionOrigin.GHIDRA_PSEUDO_C,
						TaskMonitor.DUMMY);
			StoredFunctionPreview currentPreview = previews.stream()
					.filter(preview -> preview.function().stableId().equals(currentName.stableId()))
					.findFirst()
					.orElseThrow();
			assertTrue(currentPreview.hasTopMatch(), "duplicate pseudo-C preview should have fallback match");
			assertTrue(!currentName.sameStoredFunctionIdentity(currentPreview.topMatch()),
				"top-match preview should not choose stale same-address pseudo-C");
		}
		catch (Exception e) {
			throw new AssertionError("duplicate pseudo-C identity exclusion failed", e);
		}
	}

	private void localStoreSearchesHeterogeneousNonCurrentRecords() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-heterogeneous-scope-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			String currentMd5 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
			String otherMd5 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
			String sharedPayload = "int decode(int x) { return (x ^ 0x55) + 7; }";
			BsimLikeFunction current =
				function(currentMd5, "current.exe", "FUN_1000", 0x1000, sharedPayload);
			BsimLikeFunction currentSibling =
				function(currentMd5, "current.exe", "FUN_2000", 0x2000,
					"int FUN_2000(int x) { return x - 3; }");
			BsimLikeFunction source =
				sourceFunction("src/decode.c", 32, sharedPayload);
			BsimLikeFunction otherBinary =
				function(otherMd5, "known.exe", "known_decode", 0x3000, sharedPayload);
			FunctionHashEmbeddingProvider provider =
				new FunctionHashEmbeddingProvider(config.dimension());
			LocalEmbeddingBsimStore.open(config)
					.addFunctions(List.of(current, currentSibling, source, otherBinary), provider);

			BsimLikeResponse response = LocalEmbeddingBsimStore.open(config)
					.query(List.of(current), provider, 10,
						StoredFunctionSearchScope.allExceptCurrentProgramPseudoC(currentMd5),
						TaskMonitor.DUMMY);
			List<BsimLikeSimilarityNote> notes = response.result().get(0).notes();

			assertTrue(notes.stream()
					.noneMatch(note -> note.function().origin() == FunctionOrigin.GHIDRA_PSEUDO_C &&
						note.function().executableMd5().equals(currentMd5)),
				"heterogeneous current-program search should exclude current-program pseudo-C");
			assertTrue(notes.stream()
					.anyMatch(note -> note.function().stableId().equals(source.stableId())),
				"heterogeneous current-program search should include source matches");
			assertTrue(notes.stream()
					.anyMatch(note -> note.function().stableId().equals(otherBinary.stableId())),
				"heterogeneous current-program search should include other binary pseudo-C matches");
		}
		catch (Exception e) {
			throw new AssertionError("heterogeneous non-current search failed", e);
		}
	}

	private void storedFunctionPreviewsTopMatchNames() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-preview-test");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			String sharedPayload = "return a + b;";
			BsimLikeFunction source =
				sourceFunction("src/main.c", 10, sharedPayload);
			BsimLikeFunction pseudo = function("FUN_1000", 0x1000, sharedPayload);
			BsimLikeFunction unrelated = function("FUN_2000", 0x2000,
				"int FUN_2000(int x) {\n  while (x > 0) x--;\n  return x;\n}\n");
			LocalEmbeddingBsimStore.open(config).addFunctions(List.of(source, unrelated, pseudo),
				new FunctionHashEmbeddingProvider(config.dimension()));

			List<StoredFunctionPreview> previews = LocalEmbeddingBsimStore.open(config)
					.previewTopMatches(function -> function.origin() == FunctionOrigin.GHIDRA_PSEUDO_C,
						TaskMonitor.DUMMY);
			StoredFunctionPreview sourcePreview = previews.stream()
					.filter(preview -> preview.function().stableId().equals(source.stableId()))
					.findFirst()
					.orElseThrow();

			assertTrue(sourcePreview.hasTopMatch(), "source preview should have a top match");
			assertEquals("FUN_1000", sourcePreview.topMatch().functionName(),
				"source preview top match");
			assertClose(1.0, sourcePreview.similarity(), 0.0000001,
				"source preview top similarity");
		}
		catch (Exception e) {
			throw new AssertionError("stored reverse preview failed", e);
		}
	}

	private void storedFunctionReciprocityDetectsMutualTopMatches() {
		String md5 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
		BsimLikeFunction pseudoA = function(md5, "sample.exe", "FUN_A", 0x1000,
			"int FUN_A(int x) { return x + 1; }");
		BsimLikeFunction pseudoB = function(md5, "sample.exe", "FUN_B", 0x2000,
			"int FUN_B(int x) { return x - 1; }");
		BsimLikeFunction sourceA = sourceFunction("src/a.c", 10,
			"int a(int x) { return x + 1; }");
		BsimLikeFunction sourceB = sourceFunction("src/b.c", 20,
			"int b(int x) { return x - 1; }");
			StoredFunctionSearchScope currentScope =
				StoredFunctionSearchScope.currentProgramPseudoC(md5);
			StoredFunctionSearchScope nonCurrentScope =
				StoredFunctionSearchScope.allExceptCurrentProgramPseudoC(md5);
			Map<StoredFunctionPreviewKey, StoredFunctionPreview> cache = new LinkedHashMap<>();
			cache.put(new StoredFunctionPreviewKey(sourceA.stableId(), currentScope.cacheKey()),
				new StoredFunctionPreview(sourceA, pseudoA, 0.91));
			cache.put(new StoredFunctionPreviewKey(sourceB.stableId(), currentScope.cacheKey()),
				new StoredFunctionPreview(sourceB, pseudoA, 0.87));
			cache.put(new StoredFunctionPreviewKey(pseudoA.stableId(), nonCurrentScope.cacheKey()),
				new StoredFunctionPreview(pseudoA, sourceA, 0.92));
			cache.put(new StoredFunctionPreviewKey(pseudoB.stableId(), nonCurrentScope.cacheKey()),
				new StoredFunctionPreview(pseudoB, sourceB, 0.88));

		StoredFunctionReciprocity.Status mutual = StoredFunctionReciprocity.status(
			new StoredFunctionPreview(sourceA, null, 0.0),
			cache.get(new StoredFunctionPreviewKey(sourceA.stableId(), currentScope.cacheKey())),
			currentScope, currentScope, cache);
		StoredFunctionReciprocity.Status notMutual = StoredFunctionReciprocity.status(
			new StoredFunctionPreview(sourceB, null, 0.0),
			cache.get(new StoredFunctionPreviewKey(sourceB.stableId(), currentScope.cacheKey())),
			currentScope, currentScope, cache);

		assertEquals(StoredFunctionReciprocity.Status.MUTUAL, mutual,
			"reciprocal top match status");
		assertEquals(StoredFunctionReciprocity.Status.NOT_MUTUAL, notMutual,
			"shared top match should not be reciprocal");
	}

	private void similarRegionMatcherFindsHighConfidenceStructuralMatches() {
		String pseudoC = """
			int FUN_1000(int param_1) {
			  if (param_1 > 7) {
			    local_10 = param_1 ^ 0x55;
			    return local_10 + 3;
			  }
			  return 0;
			}
			""";
		String source = """
			int decode_value(int value) {
			  if (value > 7) {
			    result = value ^ 0x55;
			    return result + 3;
			  }
			  return -1;
			}
			""";

		List<SimilarRegionMatcher.SimilarRegion> regions =
			SimilarRegionMatcher.findHighConfidenceRegions(pseudoC, source);

		assertTrue(!regions.isEmpty(), "similar region matcher should find a high confidence match");
		SimilarRegionMatcher.SimilarRegion first = regions.get(0);
		assertTrue(first.confidence() >= 0.78, "similar region confidence should be high");
		assertTrue(pseudoC.substring(first.left().start(), first.left().end()).contains("^ 0x55"),
			"pseudo-C region should include the shared operation");
		assertTrue(source.substring(first.right().start(), first.right().end()).contains("^ 0x55"),
			"source region should include the shared operation");
	}

	private void similarRegionMatcherCanReturnMoreThanThreeRegions() {
		String pseudoC = """
			int FUN_1000(int param_1) {
			  if (param_1 > 10) {
			    local_10 = param_1 ^ 0x11;
			    sink(local_10);
			  }
			  if (param_1 > 20) {
			    local_14 = param_1 + 0x22;
			    sink(local_14);
			  }
			  if (param_1 > 30) {
			    local_18 = param_1 - 0x33;
			    sink(local_18);
			  }
			  if (param_1 > 40) {
			    local_1c = param_1 * 0x44;
			    sink(local_1c);
			  }
			  return param_1;
			}
			""";
		String source = """
			int process(int value) {
			  if (value > 10) {
			    first = value ^ 0x11;
			    sink(first);
			  }
			  if (value > 20) {
			    second = value + 0x22;
			    sink(second);
			  }
			  if (value > 30) {
			    third = value - 0x33;
			    sink(third);
			  }
			  if (value > 40) {
			    fourth = value * 0x44;
			    sink(fourth);
			  }
			  return value;
			}
			""";

		List<SimilarRegionMatcher.SimilarRegion> regions =
			SimilarRegionMatcher.findHighConfidenceRegions(pseudoC, source);

		assertTrue(regions.size() > 3,
			"similar region matcher should not cap high confidence matches at three");
	}

	private void similarRegionMatcherUsesHighSignalStringAnchors() {
		String pseudoC = """
			int FUN_1000(int param_1) {
			  if (param_1 == 0) {
			    FUN_2000("certificate verify failed");
			    return -1;
			  }
			  return 0;
			}
			""";
		String source = """
			int validate_certificate(int ok) {
			  if (!ok) {
			    report_error("certificate verify failed");
			    return TLS_BAD_CERT;
			  }
			  return TLS_OK;
			}
			""";

		List<SimilarRegionMatcher.SimilarRegion> regions =
			SimilarRegionMatcher.findHighConfidenceRegions(pseudoC, source);

		assertTrue(regions.stream().anyMatch(region ->
			pseudoC.substring(region.left().start(), region.left().end())
					.contains("\"certificate verify failed\"") &&
			source.substring(region.right().start(), region.right().end())
					.contains("\"certificate verify failed\"")),
			"meaningful identical strings should anchor a highlighted region");
	}

	private void similarRegionMatcherUsesCallAndConstantAnchors() {
		String pseudoC = """
			uint FUN_1000(uint param_1) {
			  local_10 = crc32(param_1,0xedb88320);
			  return local_10 ^ 0xffffffff;
			}
			""";
		String source = """
			uint32_t finish_crc(uint32_t state) {
			  folded = crc32(state, 0xedb88320);
			  return folded ^ 0xffffffff;
			}
			""";

		List<SimilarRegionMatcher.SimilarRegion> regions =
			SimilarRegionMatcher.findHighConfidenceRegions(pseudoC, source);

		assertTrue(regions.stream().anyMatch(region ->
			pseudoC.substring(region.left().start(), region.left().end()).contains("crc32") &&
			source.substring(region.right().start(), region.right().end()).contains("crc32")),
			"shared calls and uncommon constants should anchor a highlighted region");
	}

	private void functionCodeMetricsCountsCodeTokens() {
		String stub = """
			int FUN_1000(void) {
			  // comments should not count as function length
			  return 0;
			}
			""";
		String useful = """
			int decode(int value, int mask) {
			  if (value > 7) {
			    value ^= mask;
			    value += strlen("seed");
			  }
			  return value;
			}
			""";

		int stubTokens = FunctionCodeMetrics.countCodeTokens(stub);
		int usefulTokens = FunctionCodeMetrics.countCodeTokens(useful);

		assertTrue(stubTokens < usefulTokens, "useful function should have more code tokens");
		assertEquals(5, stubTokens, "stub token count");
	}

	private void sourceMatchNameUtilitiesSanitizesSourceNames() {
		assertEquals("ns_Class_operator", SourceMatchNameUtilities.sanitizedSourceFunctionName(
			"ns::Class::operator()"), "operator name should be sanitized");
		assertEquals("src_123bad", SourceMatchNameUtilities.sanitizedSourceFunctionName(
			"123bad"), "names should not start with a digit");
		assertEquals("matched_function", SourceMatchNameUtilities.sanitizedSourceFunctionName(
			"<>"), "blank sanitized names should get a fallback");
	}

	private void sourceMatchRenamePlateCommentPreservesExistingComment() {
		BsimLikeFunction source = sourceFunction("src/crypto.c", 42,
			"int decrypt_block(int x) { return x ^ 0x55; }");
		String comment = StoredMatchNameService.sourceMatchRenamePlateComment("FUN_1000",
			"decrypt_block", source, 0.91234567,
			StoredFunctionReciprocity.Status.MUTUAL, "Existing analyst note");

		assertTrue(comment.contains("renamed this function from FUN_1000 to decrypt_block"),
			"rename plate comment should state old and new names");
		assertTrue(comment.contains("similarity 0.912346"),
			"rename plate comment should include rounded similarity");
		assertTrue(comment.contains("src/crypto.c:42-42"),
			"rename plate comment should include source location");
		assertTrue(comment.endsWith("Existing analyst note"),
			"rename plate comment should preserve existing plate comment");
	}

	private void undoConfirmationOnlyAcceptsExplicitYes() {
		assertTrue(EmbeddingBSimPlugin.isAffirmativeUndoResponse(JOptionPane.YES_OPTION),
			"yes should confirm undo");
		assertTrue(!EmbeddingBSimPlugin.isAffirmativeUndoResponse(JOptionPane.NO_OPTION),
			"no should not confirm undo");
		assertTrue(!EmbeddingBSimPlugin.isAffirmativeUndoResponse(JOptionPane.CLOSED_OPTION),
			"closed dialog should not confirm undo");
		assertTrue(!EmbeddingBSimPlugin.isAffirmativeUndoResponse(JOptionPane.CANCEL_OPTION),
			"cancel should not confirm undo");
	}

	private void similarRegionMatcherSuppressesLowConfidenceMatches() {
		String pseudoC = """
			int FUN_1000(int param_1) {
			  if (param_1 > 7) {
			    local_10 = param_1 ^ 0x55;
			    return local_10 + 3;
			  }
			  return 0;
			}
			""";
		String source = """
			void render_status(void) {
			  puts("ready");
			  status = clock();
			  while (status < 10) {
			    status++;
			  }
			}
			""";

		List<SimilarRegionMatcher.SimilarRegion> regions =
			SimilarRegionMatcher.findHighConfidenceRegions(pseudoC, source);

		assertTrue(regions.isEmpty(), "low confidence snippets should not be highlighted");
	}

	private void modelServerProviderParsesDiscoveryResponses() {
		try {
			URI modelsUri =
				ModelServerEmbeddingProvider.normalizeModelsUri("http://127.0.0.1:8000");
			assertEquals("http://127.0.0.1:8000/v1/models", modelsUri.toString(),
				"normalized models URI");
			assertEquals("http://127.0.0.1:8000/v1/models",
				ModelServerEmbeddingProvider.normalizeModelsUri("127.0.0.1:8000").toString(),
				"normalized bare models URI");
			String modelId = ModelServerEmbeddingProvider.parseFirstModelId(
				"{\"object\":\"list\",\"data\":[{\"id\":\"test-embedding-model\"}]}",
				"models response");
			assertEquals("test-embedding-model", modelId, "discovered model id");
			String requestBody =
				ModelServerEmbeddingProvider.buildEmbeddingRequestBody(modelId, "return x + 1;");
			assertTrue(requestBody.contains("\"truncate_prompt_tokens\":-1"),
				"embedding request should ask vLLM to truncate oversized inputs");
			String batchRequestBody =
				ModelServerEmbeddingProvider.buildEmbeddingRequestBody(modelId, List.of("a", "b"));
			assertTrue(batchRequestBody.contains("\"input\":[\"a\",\"b\"]"),
				"batch embedding request should send array input");

			EmbeddingVector vector = ModelServerEmbeddingProvider.parseEmbedding(
				"{\"object\":\"list\",\"data\":[{\"index\":0,\"object\":\"embedding\"," +
					"\"embedding\":[1.0,2.0,3.0,4.0]}]}");
			assertEquals(4, vector.dimension(), "discovered dimension");
			List<EmbeddingVector> vectors = ModelServerEmbeddingProvider.parseEmbeddings(
				"{\"object\":\"list\",\"data\":[" +
					"{\"index\":1,\"object\":\"embedding\",\"embedding\":[0.0,1.0]}," +
					"{\"index\":0,\"object\":\"embedding\",\"embedding\":[1.0,0.0]}]}");
			assertEquals(2, vectors.size(), "batch vector count");
			assertClose(1.0, vectors.get(0).copyValues()[0], 0.0000001,
				"batch vectors should be ordered by index");
			try {
				ModelServerEmbeddingProvider.parseEmbeddings("{\"object\":\"list\",\"data\":[" +
					"{\"index\":0,\"object\":\"embedding\",\"embedding\":[1.0,0.0]}," +
					"{\"index\":2,\"object\":\"embedding\",\"embedding\":[0.0,1.0]}]}");
				throw new AssertionError("sparse embedding indexes should be rejected");
			}
			catch (IOException expected) {
				assertTrue(expected.getMessage().contains("indexes"),
					"sparse embedding index error should be explicit");
			}
			assertTrue(ModelServerEmbeddingProvider.isRetriableTransportFailure(
				new IOException("HTTP/1.1 header parser received no bytes")),
				"header parser EOF should be retried");
			assertTrue(ModelServerEmbeddingProvider.isRetriableTransportFailure(
				new IOException("wrapped", new java.io.EOFException("EOF reached while reading"))),
				"nested EOF should be retried");
		}
		catch (Exception e) {
			throw new AssertionError("model server response parsing failed", e);
		}
	}

	private void sourceRepoServiceIngestsLocalCAndCppDefinitions() {
		try {
			Path repo = createSourceFixture("local-source-fixture");
			EmbeddingDatabaseConfig config = new EmbeddingDatabaseConfig(
				Files.createTempDirectory("embedding-bsim-source-db"), "http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			CountingEmbeddingProvider provider =
				new CountingEmbeddingProvider(new FunctionHashEmbeddingProvider(config.dimension()));
			RepoIngestResult result = new SourceRepoIngestService(provider, new FakeRepoFetcher(repo))
					.ingest(new RepoIngestRequest(config,
						RepoIngestSource.local(repo, "local/source-label")),
						TaskMonitor.DUMMY);

			assertEquals("local/source-label", result.repository(),
				"local directory repository label");
			assertEquals("Mixed C/C++", result.primaryLanguage(), "source primary language");
			assertEquals(4, result.extractedFunctions(), "source extracted functions");
			assertEquals(1, result.skippedFiles(), "malformed source candidates should be skipped");
			assertEquals(4, provider.count(EmbeddingPurpose.INGEST), "source ingest embeddings");

			BsimLikeResponse response = LocalEmbeddingBsimStore.open(config)
					.query(List.of(function("query", 0x6000, "return add(x, 1);")),
						new FunctionHashEmbeddingProvider(config.dimension()), 10);
			assertTrue(response.result().get(0).notes().stream()
					.anyMatch(note -> note.function().origin() == FunctionOrigin.SOURCE_REPO &&
						note.function().displayBody().contains("return add(x, 1);")),
				"source repo results should be searchable in the shared store");
		}
		catch (Exception e) {
			throw new AssertionError("source repo local ingest failed", e);
		}
	}

	private void sourceScannerCountsOversizedFilesForPrimaryLanguage() {
		try {
			Path root = Files.createTempDirectory("source-language-large-file-fixture");
			Files.createDirectories(root.resolve("src"));
			Files.writeString(root.resolve("src/large.c"),
				"int skipped_language_signal(void) {\n" +
					"  return 123456789;\n" +
					"}\n",
				StandardCharsets.UTF_8);
			Files.writeString(root.resolve("src/header.h"),
				"int retained_header(void) { return 1; }\n",
				StandardCharsets.UTF_8);
			ResolvedSourceRepo repo = new ResolvedSourceRepo(root, root.toUri().toString(),
				"source-language-large-file-fixture", "local", "");

			SourceScanResult result = new SourceRepoScanner()
					.scan(repo, 40, TaskMonitor.DUMMY);

			assertEquals(SourceLanguage.C, result.primaryLanguage(),
				"oversized C files should still count toward primary language");
			assertEquals(1, result.skippedFiles(), "oversized source file should be skipped");
		}
		catch (Exception e) {
			throw new AssertionError("oversized source language scan failed", e);
		}
	}

	private void sourceScanCacheRoundTripsCompletedScan() {
		try {
			Path root = Files.createTempDirectory("source-scan-cache-fixture");
			ResolvedSourceRepo repo = new ResolvedSourceRepo(root, root.toUri().toString(),
				"source-scan-cache-fixture", "local", "");
			BsimLikeFunction function = sourceFunction("src/main.c", 10,
				"int add(int a, int b) { return a + b; }");
			SourceScanResult result =
				new SourceScanResult(repo, SourceLanguage.C, 1, 0, List.of(function));
			Path cacheRoot = Files.createTempDirectory("source-scan-cache");

			SourceScanCache.save(result, 2 * 1024 * 1024, "fingerprint-a", cacheRoot,
				TaskMonitor.DUMMY);
			SourceScanResult cached = SourceScanCache.load(repo, 2 * 1024 * 1024,
				"fingerprint-a", cacheRoot, TaskMonitor.DUMMY);
			SourceScanResult miss = SourceScanCache.load(repo, 2 * 1024 * 1024,
				"fingerprint-b", cacheRoot, TaskMonitor.DUMMY);

			assertEquals(1, cached.functions().size(), "cached function count");
			assertEquals(function.stableId(), cached.functions().get(0).stableId(),
				"cached function stable id");
			assertEquals(SourceLanguage.C, cached.primaryLanguage(), "cached primary language");
			assertTrue(miss == null, "cache should miss when fingerprint changes");
		}
		catch (Exception e) {
			throw new AssertionError("source scan cache failed", e);
		}
	}

	private void sourceScanCacheMissesIncompleteOrDifferentInputs() {
		try {
			Path root = Files.createTempDirectory("source-scan-cache-miss-fixture");
			ResolvedSourceRepo repo = new ResolvedSourceRepo(root, root.toUri().toString(),
				"source-scan-cache-miss-fixture", "local", "");
			BsimLikeFunction function = sourceFunction("src/main.c", 10,
				"int add(int a, int b) { return a + b; }");
			SourceScanResult result =
				new SourceScanResult(repo, SourceLanguage.C, 1, 0, List.of(function));
			Path cacheRoot = Files.createTempDirectory("source-scan-cache-miss");

			SourceScanCache.save(result, 1024, "fingerprint-a", cacheRoot, TaskMonitor.DUMMY);
			assertTrue(SourceScanCache.load(repo, 2048, "fingerprint-a", cacheRoot,
				TaskMonitor.DUMMY) == null,
				"cache should miss when max file size changes");
			Path rowsFile;
			try (var stream = Files.walk(cacheRoot)) {
				rowsFile = stream.filter(path -> path.getFileName().toString().equals("functions.tsv"))
						.findFirst()
						.orElseThrow();
			}
			Files.delete(rowsFile);

			assertTrue(SourceScanCache.load(repo, 1024, "fingerprint-a", cacheRoot,
				TaskMonitor.DUMMY) == null,
				"cache should miss when completed rows are missing");
		}
		catch (Exception e) {
			throw new AssertionError("source scan cache miss handling failed", e);
		}
	}

	private void sourceRepoServiceUsesGithubFetcher() {
		try {
			Path repo = createSourceFixture("github-source-fixture");
			EmbeddingDatabaseConfig config = new EmbeddingDatabaseConfig(
				Files.createTempDirectory("embedding-bsim-github-db"), "http://localhost:8000", 32);
			RepoIngestResult result = new SourceRepoIngestService(
				new FunctionHashEmbeddingProvider(config.dimension()), new FakeRepoFetcher(repo))
						.ingest(new RepoIngestRequest(config,
							RepoIngestSource.github("https://github.com/example/project#v1")),
							TaskMonitor.DUMMY);
			assertEquals("example/project", result.repository(), "fake github repository");
			assertEquals("v1", result.reference(), "fake github reference");
			assertEquals(4, result.ingestedFunctions(), "fake github ingested functions");
		}
		catch (Exception e) {
			throw new AssertionError("source repo github ingest failed", e);
		}
	}

	private void githubFetcherUsesValidCachedDownload() {
		try {
			Path cache = Files.createTempDirectory("embedding-bsim-github-cache");
			Path target = cache.resolve("github-example-project-" + HashUtilities.md5Hex("v1"));
			Path root = target.resolve("example-project-root");
			Files.createDirectories(root.resolve("src"));
			Files.writeString(root.resolve("src/main.c"),
				"int cached(void) { return 7; }\n", StandardCharsets.UTF_8);
			writeGithubCacheManifest(target, root, "example", "project", "v1");

			ResolvedSourceRepo repo = new GithubRepositoryFetcher()
					.fetch("https://github.com/example/project#v1", cache, TaskMonitor.DUMMY);

			assertEquals(root.toAbsolutePath(), repo.root(), "cached github root");
			assertEquals("example/project", repo.repository(), "cached github repository");
			assertEquals("v1", repo.reference(), "cached github ref");
		}
		catch (Exception e) {
			throw new AssertionError("github cached fetch failed", e);
		}
	}

	private void githubFetcherRetriesTransientArchiveDownloadFailures() {
		try {
			Path cache = Files.createTempDirectory("embedding-bsim-github-retry-cache");
			byte[] validZip = createZipBytes("example-project-root/src/main.c",
				"int recovered(void) { return 7; }\n");
			int[] attempts = new int[1];
			GithubRepositoryFetcher.ArchiveDownloadStrategy strategy =
				new GithubRepositoryFetcher.ArchiveDownloadStrategy() {
					@Override
					public String name() {
						return "test flaky archive";
					}

					@Override
					public void download(String owner, String repo, String ref, Path archive,
							int attempt, TaskMonitor monitor) throws IOException {
						attempts[0]++;
						if (attempts[0] == 1) {
							throw new java.net.SocketException("connection reset");
						}
						Files.write(archive, validZip);
					}
				};

			ResolvedSourceRepo repo = new GithubRepositoryFetcher(List.of(strategy))
					.fetch("https://github.com/example/project#v1", cache, TaskMonitor.DUMMY);

			assertEquals(2, attempts[0], "github archive retry count");
			assertEquals("example/project", repo.repository(), "retried github repository");
			assertEquals("v1", repo.reference(), "retried github ref");
			assertTrue(Files.isRegularFile(repo.root().resolve("src/main.c")),
				"retried github source file");
			assertTrue(Files.isRegularFile(repo.root().getParent()
					.resolve(".bsimembedding-github-cache.properties")),
				"retried github manifest");
		}
		catch (Exception e) {
			throw new AssertionError("github transient archive retry failed", e);
		}
	}

	private void githubFetcherFallsBackToRawSourceTreeAfterArchiveFailures() {
		try {
			Path cache = Files.createTempDirectory("embedding-bsim-github-tree-fallback-cache");
			byte[] invalidZip = "not a complete zip".getBytes(StandardCharsets.UTF_8);
			int[] archiveAttempts = new int[1];
			int[] rawFallbacks = new int[1];
			GithubRepositoryFetcher.ArchiveDownloadStrategy brokenArchive =
				new GithubRepositoryFetcher.ArchiveDownloadStrategy() {
					@Override
					public String name() {
						return "test broken archive";
					}

					@Override
					public void download(String owner, String repo, String ref, Path archive,
							int attempt, TaskMonitor monitor) throws IOException {
						archiveAttempts[0]++;
						Files.write(archive, invalidZip);
					}
				};
			GithubRepositoryFetcher.SourceTreeFallbackStrategy treeFallback =
				new GithubRepositoryFetcher.SourceTreeFallbackStrategy() {
					@Override
					public String name() {
						return "test raw source fallback";
					}

					@Override
					public void fetch(String owner, String repo, String ref, Path root,
							TaskMonitor monitor) throws IOException {
						rawFallbacks[0]++;
						Files.createDirectories(root.resolve("src"));
						Files.writeString(root.resolve("src/from_raw.c"),
							"int from_raw(void) { return 11; }\n", StandardCharsets.UTF_8);
						Files.createDirectories(root.resolve(".git"));
						Files.writeString(root.resolve(".git/config"),
							"[remote \"origin\"]\n", StandardCharsets.UTF_8);
					}
				};

			ResolvedSourceRepo repo = new GithubRepositoryFetcher(List.of(brokenArchive), treeFallback)
					.fetch("https://github.com/example/project#v1", cache, TaskMonitor.DUMMY);

			assertEquals(1, archiveAttempts[0], "github archive validation failure attempts");
			assertEquals(1, rawFallbacks[0], "github raw source fallback count");
			assertEquals("example/project", repo.repository(), "fallback github repository");
			assertTrue(Files.isRegularFile(repo.root().resolve("src/from_raw.c")),
				"fallback source file");
			assertTrue(!Files.exists(repo.root().resolve(".git")),
				"fallback git metadata should be removed");
		}
		catch (Exception e) {
			throw new AssertionError("github raw source tree fallback failed", e);
		}
	}

	private void sourceRepoServiceIngestsLocalGitRepository() {
		if (!gitAvailable()) {
			return;
		}
		try {
			GitFixture fixture = createGitFixture("embedding-bsim-local-git-work");
			EmbeddingDatabaseConfig config = new EmbeddingDatabaseConfig(
				Files.createTempDirectory("embedding-bsim-local-git-db"),
				"http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);
			CountingEmbeddingProvider provider =
				new CountingEmbeddingProvider(new FunctionHashEmbeddingProvider(config.dimension()));

			RepoIngestResult result = new SourceRepoIngestService(provider,
				new FakeRepoFetcher(fixture.workTree()))
						.ingest(new RepoIngestRequest(config,
							RepoIngestSource.localGit(fixture.workTree(), "HEAD", "")),
							TaskMonitor.DUMMY);
			List<BsimLikeFunction> functions = LocalEmbeddingBsimStore.open(config).listFunctions();

			assertEquals("example/local-git-fixture", result.repository(),
				"local git repository label");
			assertEquals("HEAD@" + fixture.commit().substring(0, 12), result.reference(),
				"local git reference");
			assertEquals(1, result.ingestedFunctions(), "local git ingested functions");
			assertEquals(1, functions.size(), "local git stored functions");
			assertEquals("https://github.com/example/local-git-fixture",
				functions.get(0).sourceUri(), "local git normalized source URI");
			assertEquals(result.reference(), functions.get(0).reference(),
				"local git function reference");
		}
		catch (Exception e) {
			throw new AssertionError("local git ingest failed", e);
		}
	}

	private void sourceRepoServiceIngestsBareLocalGitMirror() {
		if (!gitAvailable()) {
			return;
		}
		try {
			GitFixture fixture = createGitFixture("embedding-bsim-local-git-mirror-work");
			Path mirror = Files.createTempDirectory("embedding-bsim-local-git-mirror")
					.resolve("fixture.git");
			runProcess(null, "git", "clone", "--mirror", fixture.workTree().toString(),
				mirror.toString());
			EmbeddingDatabaseConfig config = new EmbeddingDatabaseConfig(
				Files.createTempDirectory("embedding-bsim-local-git-mirror-db"),
				"http://localhost:8000", 32);
			LocalEmbeddingBsimStore.create(config);

			RepoIngestResult result = new SourceRepoIngestService(
				new FunctionHashEmbeddingProvider(config.dimension()), new FakeRepoFetcher(mirror))
						.ingest(new RepoIngestRequest(config,
							RepoIngestSource.localGit(mirror, "HEAD", "fixture/mirror")),
							TaskMonitor.DUMMY);
			List<BsimLikeFunction> functions = LocalEmbeddingBsimStore.open(config).listFunctions();

			assertEquals("fixture/mirror", result.repository(), "bare mirror repository label");
			assertEquals("HEAD@" + fixture.commit().substring(0, 12), result.reference(),
				"bare mirror reference");
			assertEquals(1, result.ingestedFunctions(), "bare mirror ingested functions");
			assertEquals(1, functions.size(), "bare mirror stored functions");
			assertEquals("src/git_fixture.c", functions.get(0).filePath(),
				"bare mirror should parse exported tree paths");
		}
		catch (Exception e) {
			throw new AssertionError("bare local git mirror ingest failed", e);
		}
	}

	private void sourceScannerHandlesDeepParseTrees() {
		try {
			Path root = Files.createTempDirectory("deep-source-fixture");
			Files.createDirectories(root.resolve("src"));
			Files.writeString(root.resolve("src/deep.c"), deepFunctionSource(12000));
			ResolvedSourceRepo repo = new ResolvedSourceRepo(root, root.toUri().toString(),
				"deep-source-fixture", "local", "");

			SourceScanResult result = new SourceRepoScanner()
					.scan(repo, 2 * 1024 * 1024, TaskMonitor.DUMMY);

			assertEquals(1, result.functions().size(), "deep parse tree extracted functions");
			assertEquals("deep", result.functions().get(0).functionName(), "deep function name");
		}
		catch (Exception e) {
			throw new AssertionError("deep source scan failed", e);
		}
	}

	private void localStoreReadsV1Records() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-v1-db");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 2);
			LocalEmbeddingBsimStore.create(config);
			String record = String.join("\t",
				"v1",
				"0123456789abcdef0123456789abcdef",
				encode("legacy.exe"),
				encode("x86:LE:64"),
				encode("gcc"),
				encode("legacy"),
				Long.toUnsignedString(0x1000, 16),
				encode("return 1;"),
				"1.0,0.0");
			Files.writeString(directory.resolve("functions.tsv"),
				"# legacy records\n" + record + "\n");

			BsimLikeResponse response = LocalEmbeddingBsimStore.open(config)
					.query(List.of(function("query", 0x7000, "return 1;")),
						new FunctionHashEmbeddingProvider(config.dimension()), 1);
			BsimLikeFunction match = response.result().get(0).notes().get(0).function();
			assertEquals(FunctionOrigin.GHIDRA_PSEUDO_C, match.origin(), "legacy origin");
			assertEquals("legacy", match.functionName(), "legacy function name");
		}
		catch (Exception e) {
			throw new AssertionError("v1 store read failed", e);
		}
	}

	private void localStoreReadsV2NameAuthorityByPattern() {
		try {
			Path directory = Files.createTempDirectory("embedding-bsim-v2-name-authority-db");
			EmbeddingDatabaseConfig config =
				new EmbeddingDatabaseConfig(directory, "http://localhost:8000", 2);
			LocalEmbeddingBsimStore.create(config);
			BsimLikeFunction anonymous =
				function("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "legacy.exe", "FUN_001000",
					0x1000, "return 1;");
			BsimLikeFunction named =
				function("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "legacy.exe", "decode_packet",
					0x2000, "return 1;");
			Files.writeString(directory.resolve("functions.tsv"),
				"# v2 records\n" +
					formatV2(anonymous, "1.0,0.0") + "\n" +
					formatV2(named, "0.0,1.0") + "\n");

			List<BsimLikeFunction> functions = LocalEmbeddingBsimStore.open(config).listFunctions();

			BsimLikeFunction readAnonymous = functions.stream()
					.filter(function -> function.functionName().equals("FUN_001000"))
					.findFirst()
					.orElseThrow();
			BsimLikeFunction readNamed = functions.stream()
					.filter(function -> function.functionName().equals("decode_packet"))
					.findFirst()
					.orElseThrow();
			assertTrue(!readAnonymous.canProvideName(),
				"v2 default-looking names should derive search-only authority");
			assertTrue(readNamed.canProvideName(),
				"v2 meaningful names should derive name-source authority");
		}
		catch (Exception e) {
			throw new AssertionError("v2 name authority read failed", e);
		}
	}

	private void headlessArgumentsParseExplicitFlags() {
		HeadlessArguments args = HeadlessArguments.parse(new String[] {
			"--command", "status",
			"--db", "/tmp/embedding-db",
			"--apply",
			"--top-n=7",
			"--source-filter", "openssl",
			"--api-key-env", "TEAM_KEY"
		});
		assertEquals("TEAM_KEY", args.require("api-key-env"), "headless api key variable");
		assertEquals("status", args.command(), "headless command");
		assertEquals(Path.of("/tmp/embedding-db").toAbsolutePath(), args.dbPath(),
			"headless db path");
		assertTrue(args.flag("apply"), "headless apply flag");
		assertEquals(7, args.intValue("top-n", 50), "headless top-n");
		assertEquals("openssl", args.optionalAny("", "match-filter", "source-filter"),
			"headless alias lookup");
		assertThrows(IllegalArgumentException.class,
			() -> HeadlessArguments.parse(new String[] { "unexpected" }),
			"Unexpected positional argument");
	}

	private void headlessArgumentsRejectInvalidInputs() {
		HeadlessArguments falseFlag = HeadlessArguments.parse(new String[] {
			"--command=status",
			"--db", "/tmp/embedding-db",
			"--apply=false"
		});
		assertTrue(!falseFlag.flag("apply"), "headless false flag should be false");

		HeadlessArguments missingCommand =
			HeadlessArguments.parse(new String[] { "--command" });
		assertThrows(IllegalArgumentException.class, missingCommand::command,
			"--command is required");
		HeadlessArguments missingDb =
			HeadlessArguments.parse(new String[] { "--command", "status", "--db" });
		assertThrows(IllegalArgumentException.class, missingDb::dbPath,
			"--db is required");
		HeadlessArguments badInt = HeadlessArguments.parse(new String[] {
			"--command", "search-program",
			"--db", "/tmp/embedding-db",
			"--top-n", "many"
		});
		assertThrows(IllegalArgumentException.class, () -> badInt.intValue("top-n", 10),
			"--top-n must be an integer");
		HeadlessArguments badFlag = HeadlessArguments.parse(new String[] {
			"--command", "apply-names",
			"--db", "/tmp/embedding-db",
			"--apply", "maybe"
		});
		assertThrows(IllegalArgumentException.class, () -> badFlag.flag("apply"),
			"--apply must be a boolean flag");
	}

	private void headlessResultWriterEmitsSearchJsonlWithoutBodiesByDefault() {
		try {
			Path output = Files.createTempFile("embedding-bsim-headless", ".jsonl");
			BsimLikeFunction query = function("query", 0x2000,
				"int query(int x) { return x + 1; }");
			BsimLikeFunction match = sourceFunction("src/add.c", 12,
				"int add(int x) { return x + 1; }");
			BsimLikeResponse response = new BsimLikeResponse(1, 1, 1,
				List.of(new BsimLikeSimilarityResult(query, 1,
					List.of(new BsimLikeSimilarityNote(match, 0.875, 0.875)))));
			String summary;
			try (HeadlessResultWriter writer = HeadlessResultWriter.open(output, false)) {
				summary = writer.writeSearchResults("search-program", response, UNCHECKED_IDENTITY);
			}
			String jsonl = Files.readString(output, StandardCharsets.UTF_8);
			assertTrue(jsonl.contains("\"recordType\":\"searchResult\""),
				"headless JSONL search result record");
			assertTrue(jsonl.contains("\"matchFunctionName\":\"add\""),
				"headless JSONL match function name");
			assertTrue(!jsonl.contains("embeddingPayload"),
				"headless JSONL should omit bodies by default");
			assertTrue(summary.contains("\"resultCount\":1"),
				"headless summary result count");
		}
		catch (IOException e) {
			throw new AssertionError("headless JSONL writer failed", e);
		}
	}

	private void headlessResultWriterIncludesBodiesAndRootCauseErrors() {
		try {
			Path searchOutput = Files.createTempFile("embedding-bsim-headless-bodies", ".jsonl");
			BsimLikeFunction query = function("query\"name", 0x2000,
				"int query(int x) {\n  return x + 1;\n}\n");
			BsimLikeFunction match = sourceFunction("src/quoted.c", 12,
				"int add(int x) {\n  return x + \"literal\"[0];\n}\n");
			BsimLikeResponse response = new BsimLikeResponse(1, 1, 1,
				List.of(new BsimLikeSimilarityResult(query, 1,
					List.of(new BsimLikeSimilarityNote(match, 0.875, 0.875)))));
			try (HeadlessResultWriter writer = HeadlessResultWriter.open(searchOutput, true)) {
				writer.writeSearchResults("search-program", response, UNCHECKED_IDENTITY);
			}
			List<String> lines = Files.readAllLines(searchOutput, StandardCharsets.UTF_8);
			JsonObject searchRecord = JsonParser.parseString(lines.get(0)).getAsJsonObject();

			assertEquals("searchResult", searchRecord.get("recordType").getAsString(),
				"headless body JSONL record type");
			assertEquals(query.body(), searchRecord.get("embeddingPayload").getAsString(),
				"headless JSONL query body round trip");
			assertEquals(match.displayBody(), searchRecord.get("matchDisplayBody").getAsString(),
				"headless JSONL match display body round trip");

			Path errorOutput = Files.createTempFile("embedding-bsim-headless-error", ".jsonl");
			try (HeadlessResultWriter writer = HeadlessResultWriter.open(errorOutput, false)) {
				writer.writeError("search-program",
					new IllegalStateException("outer", new IOException("inner failure")));
			}
			JsonObject errorRecord = JsonParser
					.parseString(Files.readString(errorOutput, StandardCharsets.UTF_8).trim())
					.getAsJsonObject();
			assertEquals("error", errorRecord.get("recordType").getAsString(),
				"headless error JSONL record type");
			assertEquals(IOException.class.getName(),
				errorRecord.get("exceptionClass").getAsString(),
				"headless error should report root exception class");
			assertEquals("inner failure", errorRecord.get("message").getAsString(),
				"headless error should report root exception message");
		}
		catch (IOException e) {
			throw new AssertionError("headless JSONL body/error writer failed", e);
		}
	}

	private Path createSourceFixture(String prefix) throws IOException {
		Path root = Files.createTempDirectory(prefix);
		Files.createDirectories(root.resolve("src"));
		Files.createDirectories(root.resolve("include"));
		Files.createDirectories(root.resolve("vendor"));
		Files.writeString(root.resolve("src/main.c"),
			"int proto(int x);\n" +
				"int add(int a, int b) { return a + b; }\n" +
				"static void noop(void) { }\n" +
				"int callit(int x) { return add(x, 1); }\n");
		Files.writeString(root.resolve("include/math.hpp"),
			"namespace ns {\n" +
				"template<class T> T twice(T v) { return v + v; }\n" +
				"class C { public: int m(int x) const { return x + 1; } };\n" +
				"}\n");
		Files.writeString(root.resolve("vendor/ignored.c"),
			"int vendor_func(void) { return 99; }\n");
		Files.write(root.resolve("src/not-really-source.h"),
			new byte[] { (byte) 0xe2, (byte) 0x28, (byte) 0xa1 });
		return root;
	}

	private String deepFunctionSource(int depth) {
		StringBuilder builder = new StringBuilder("int deep(int x) { return ");
		for (int i = 0; i < depth; i++) {
			builder.append('(');
		}
		builder.append("x + 1");
		for (int i = 0; i < depth; i++) {
			builder.append(')');
		}
		builder.append("; }\n");
		return builder.toString();
	}

	private GitFixture createGitFixture(String prefix) throws IOException, InterruptedException {
		Path workTree = Files.createTempDirectory(prefix);
		Files.createDirectories(workTree.resolve("src"));
		Files.writeString(workTree.resolve("src/git_fixture.c"),
			"int git_fixture(int x) {\n" +
				"  if (x > 4) {\n" +
				"    return x + 8;\n" +
				"  }\n" +
				"  return x - 1;\n" +
				"}\n",
			StandardCharsets.UTF_8);
		runProcess(workTree, "git", "init");
		runProcess(workTree, "git", "config", "user.email", "bsim@example.invalid");
		runProcess(workTree, "git", "config", "user.name", "Embedding BSim Test");
		runProcess(workTree, "git", "remote", "add", "origin",
			"https://github.com/example/local-git-fixture.git");
		runProcess(workTree, "git", "add", "src/git_fixture.c");
		runProcess(workTree, "git", "commit", "-m", "add fixture");
		String commit = runProcess(workTree, "git", "rev-parse", "HEAD").trim();
		return new GitFixture(workTree, commit);
	}

	private boolean gitAvailable() {
		try {
			runProcess(null, "git", "--version");
			return true;
		}
		catch (Exception e) {
			return false;
		}
	}

	private String runProcess(Path directory, String... command)
			throws IOException, InterruptedException {
		ProcessBuilder builder = new ProcessBuilder(command);
		if (directory != null) {
			builder.directory(directory.toFile());
		}
		builder.redirectErrorStream(true);
		Process process = builder.start();
		String output = new String(process.getInputStream().readAllBytes(),
			StandardCharsets.UTF_8);
		int exitCode = process.waitFor();
		if (exitCode != 0) {
			throw new IOException(String.join(" ", command) + " failed with exit " +
				exitCode + ": " + output);
		}
		return output;
	}

	private void writeGithubCacheManifest(Path target, Path root, String owner, String repo,
			String ref) throws IOException {
		Properties properties = new Properties();
		TreeHash hash = testTreeHash(root);
		properties.setProperty("version", "1");
		properties.setProperty("owner", owner);
		properties.setProperty("repo", repo);
		properties.setProperty("ref", ref);
		properties.setProperty("root", target.relativize(root).toString());
		properties.setProperty("sha256", hash.sha256());
		properties.setProperty("fileCount", Integer.toString(hash.fileCount()));
		properties.setProperty("byteCount", Long.toString(hash.byteCount()));
		try (var writer = Files.newBufferedWriter(
			target.resolve(".bsimembedding-github-cache.properties"), StandardCharsets.UTF_8)) {
			properties.store(writer, "test cache");
		}
	}

	private byte[] createZipBytes(String entryName, String text) throws IOException {
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
			zip.putNextEntry(new ZipEntry(entryName));
			zip.write(text.getBytes(StandardCharsets.UTF_8));
			zip.closeEntry();
		}
		return bytes.toByteArray();
	}

	private TreeHash testTreeHash(Path root) throws IOException {
		MessageDigest digest = HashUtilities.sha256Digest();
		int count = 0;
		long bytes = 0;
		try (var stream = Files.walk(root)) {
			for (Path file : stream.filter(Files::isRegularFile)
					.sorted((left, right) -> root.relativize(left).toString()
							.compareTo(root.relativize(right).toString()))
					.toList()) {
				String relative = root.relativize(file).toString().replace('\\', '/');
				long size = Files.size(file);
				digest.update(relative.getBytes(StandardCharsets.UTF_8));
				digest.update((byte) 0);
				digest.update(Long.toString(size).getBytes(StandardCharsets.UTF_8));
				digest.update((byte) 0);
				digest.update(Files.readAllBytes(file));
				count++;
				bytes += size;
			}
		}
		return new TreeHash(HashUtilities.digestHex(digest), count, bytes);
	}

	private record TreeHash(String sha256, int fileCount, long byteCount) {
	}

	private BsimLikeFunction function(String name, long address, String body) {
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "sample.exe", "x86:LE:64",
			"gcc", name, address, body);
	}

	private BsimLikeFunction function(String executableMd5, String executableName, String name,
			long address, String body) {
		return new BsimLikeFunction(executableMd5, executableName, "x86:LE:64",
			"gcc", name, address, body);
	}

	private BsimLikeFunction sourceFunction(String path, int line, String body) {
		return sourceFunction("example/project", "main", path, line, "add", body);
	}

	private BsimLikeFunction sourceFunction(String repository, String reference, String path,
			int line, String name, String body) {
		return new BsimLikeFunction("11111111111111111111111111111111", repository,
			"Mixed C/C++", "source", name, line, body,
			"source:" + HashUtilities.md5Hex(repository + reference + path + line + body),
			FunctionOrigin.SOURCE_REPO, "source:Mixed C/C++", body,
			"https://github.com/" + repository, repository, reference, path, line, line, 0,
			body.length());
	}

	private static String encode(String text) {
		return java.util.Base64.getUrlEncoder()
				.withoutPadding()
				.encodeToString(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
	}

	private String formatV2(BsimLikeFunction function, String vectorText) {
		return String.join("\t",
			"v2",
			encode(function.stableId()),
			function.origin().name(),
			function.executableMd5(),
			encode(function.executableName()),
			encode(function.architecture()),
			encode(function.compiler()),
			encode(function.functionName()),
			Long.toUnsignedString(function.address(), 16),
			encode(function.body()),
			encode(function.bodyKind()),
			encode(function.displayBody()),
			encode(function.sourceUri()),
			encode(function.repository()),
			encode(function.reference()),
			encode(function.filePath()),
			Integer.toString(function.startLine()),
			Integer.toString(function.endLine()),
			Integer.toString(function.startByte()),
			Integer.toString(function.endByte()),
			vectorText);
	}

	private void assertEquals(Object expected, Object actual, String label) {
		if (!expected.equals(actual)) {
			throw new AssertionError(label + ": expected " + expected + " but was " + actual);
		}
	}

	private void assertClose(double expected, double actual, double tolerance, String label) {
		if (Math.abs(expected - actual) > tolerance) {
			throw new AssertionError(label + ": expected " + expected + " but was " + actual);
		}
	}

	private void assertTrue(boolean condition, String label) {
		if (!condition) {
			throw new AssertionError(label);
		}
	}

	private void assertThrows(Class<? extends Throwable> expectedType, Runnable action,
			String expectedMessage) {
		try {
			action.run();
		}
		catch (Throwable thrown) {
			if (!expectedType.isInstance(thrown)) {
				throw new AssertionError("expected " + expectedType + " but got " + thrown);
			}
			if (!thrown.getMessage().contains(expectedMessage)) {
				throw new AssertionError("expected message containing '" + expectedMessage +
					"' but got '" + thrown.getMessage() + "'");
			}
			return;
		}
		throw new AssertionError("expected exception " + expectedType.getName());
	}

	private static final class CountingEmbeddingProvider implements EmbeddingProvider {
		private final EmbeddingProvider delegate;
		private final Map<EmbeddingPurpose, Integer> counts = new EnumMap<>(EmbeddingPurpose.class);
		private final List<BsimLikeFunction> embeddedFunctions = new ArrayList<>();

		private CountingEmbeddingProvider(EmbeddingProvider delegate) {
			this.delegate = delegate;
		}

		@Override
		public EmbeddingVector embed(BsimLikeFunction function, EmbeddingPurpose purpose) {
			counts.merge(purpose, 1, Integer::sum);
			embeddedFunctions.add(function);
			return delegate.embed(function, purpose);
		}

		private int count(EmbeddingPurpose purpose) {
			return counts.getOrDefault(purpose, 0);
		}
	}

	private static final class FakeRepoFetcher implements RepoFetcher {
		private final Path root;

		private FakeRepoFetcher(Path root) {
			this.root = root;
		}

		@Override
		public ResolvedSourceRepo fetch(String githubUrl, Path cacheDirectory, TaskMonitor monitor)
				throws IOException, InterruptedException, CancelledException {
			return new ResolvedSourceRepo(root, "https://github.com/example/project",
				"example/project", "v1", "deadbeef");
		}
	}

	private record GitFixture(Path workTree, String commit) {
	}

}
