package ghidra.features.bsim.embedding.source;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.nio.file.*;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class SourceRepoIngestService {

	private final EmbeddingProvider fixedProvider;
	private final RepoFetcher repoFetcher;
	private final LocalGitRepositoryFetcher localGitFetcher = new LocalGitRepositoryFetcher();

	public SourceRepoIngestService() {
		this(null, new GithubRepositoryFetcher());
	}

	public SourceRepoIngestService(EmbeddingProvider fixedProvider, RepoFetcher repoFetcher) {
		this.fixedProvider = fixedProvider;
		this.repoFetcher = repoFetcher;
	}

	public RepoIngestResult ingest(RepoIngestRequest request, TaskMonitor monitor) throws Exception {
		return ingest(request, IdentityConsent.DENY, monitor);
	}

	/**
	 * Scans the repository and adds its functions. The server's model is checked first
	 * ({@link IdentityGuard#beforeAdd}), so a refused add fetches and parses nothing; the result
	 * carries that decision, with what it recorded or updated.
	 *
	 * @param consent asked when the server would become the database's custom model
	 * @throws IdentityRefusedException if the server's model does not fit the database
	 */
	public RepoIngestResult ingest(RepoIngestRequest request, IdentityConsent consent,
			TaskMonitor monitor) throws Exception {
		EmbeddingProvider provider = fixedProvider == null ?
			ModelServerEmbeddingProvider.fromConfig(request.config()) : fixedProvider;
		LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(request.config());
		IdentityDecision identity =
			IdentityGuard.beforeAdd(request.config(), provider, consent, monitor);

		Path cacheDirectory = request.config().directory().resolve("source-cache");
		Files.createDirectories(cacheDirectory);
		TreeSitterNativeLibrary.configure(cacheDirectory);

		ResolvedSourceRepo repo = resolveRepo(request, cacheDirectory, monitor);
		SourceScanResult scan = new SourceRepoScanner()
				.scan(repo, request.maxFileBytes(), cacheDirectory.resolve("parsed-source"), monitor);

		int ingested = store.addFunctions(scan.functions(), provider, monitor, consent);
		int cutInputs =
			provider instanceof ModelServerEmbeddingProvider server ? server.cutInputCount() : 0;
		return new RepoIngestResult(repo.repository(), repo.reference(),
			scan.primaryLanguage().displayName(), scan.scannedFiles(), scan.skippedFiles(),
			scan.functions().size(), ingested, cutInputs, identity);
	}

	private ResolvedSourceRepo resolveRepo(RepoIngestRequest request, Path cacheDirectory,
			TaskMonitor monitor) throws Exception {
		if (request.source().kind() == RepoSourceKind.LOCAL_DIRECTORY) {
			Path root = request.source().localPath().toAbsolutePath();
			String repository = request.source().repositoryLabel().isBlank() ?
				root.getFileName().toString() : request.source().repositoryLabel();
			return new ResolvedSourceRepo(root, root.toUri().toString(), repository, "local", "");
		}
		if (request.source().kind() == RepoSourceKind.LOCAL_GIT_REPOSITORY) {
			return localGitFetcher.fetch(request.source(), cacheDirectory, monitor);
		}
		return repoFetcher.fetch(request.source().githubUrl(), cacheDirectory, monitor);
	}
}
