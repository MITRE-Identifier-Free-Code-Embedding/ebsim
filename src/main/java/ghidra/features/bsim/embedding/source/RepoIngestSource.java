package ghidra.features.bsim.embedding.source;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.nio.file.Path;
import java.util.Objects;

public record RepoIngestSource(
	RepoSourceKind kind,
	Path localPath,
	String githubUrl,
	String gitRef,
	String repositoryLabel) {

	public static RepoIngestSource local(Path path) {
		return local(path, "");
	}

	public static RepoIngestSource local(Path path, String repositoryLabel) {
		return new RepoIngestSource(RepoSourceKind.LOCAL_DIRECTORY,
			Objects.requireNonNull(path, "path").toAbsolutePath(), "", "",
			repositoryLabel == null ? "" : repositoryLabel.trim());
	}

	public static RepoIngestSource github(String url) {
		String text = Objects.requireNonNull(url, "url").trim();
		if (text.isEmpty()) {
			throw new IllegalArgumentException("url must not be blank");
		}
		return new RepoIngestSource(RepoSourceKind.GITHUB_PUBLIC, null, text, "", "");
	}

	public static RepoIngestSource localGit(Path path, String ref, String repositoryLabel) {
		return new RepoIngestSource(RepoSourceKind.LOCAL_GIT_REPOSITORY,
			Objects.requireNonNull(path, "path").toAbsolutePath(), "",
			ref == null ? "" : ref.trim(),
			repositoryLabel == null ? "" : repositoryLabel.trim());
	}

	public RepoIngestSource {
		kind = Objects.requireNonNull(kind, "kind");
		githubUrl = githubUrl == null ? "" : githubUrl.trim();
		gitRef = gitRef == null ? "" : gitRef.trim();
		repositoryLabel = repositoryLabel == null ? "" : repositoryLabel.trim();
		if (kind == RepoSourceKind.LOCAL_DIRECTORY ||
			kind == RepoSourceKind.LOCAL_GIT_REPOSITORY) {
			localPath = Objects.requireNonNull(localPath, "localPath").toAbsolutePath();
		}
		else if (kind == RepoSourceKind.GITHUB_PUBLIC && githubUrl.isBlank()) {
			throw new IllegalArgumentException("githubUrl must not be blank");
		}
	}
}
