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


import java.io.IOException;
import java.nio.file.Path;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public interface RepoFetcher {
	ResolvedSourceRepo fetch(String githubUrl, Path cacheDirectory, TaskMonitor monitor)
			throws IOException, InterruptedException, CancelledException;
}
