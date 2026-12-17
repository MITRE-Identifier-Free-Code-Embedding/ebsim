package ghidra.features.bsim.embedding;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.identity.IdentityGuard;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.SearchQueryException;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.ProgressEstimate;

import java.util.*;

import javax.swing.SwingUtilities;

import ghidra.program.model.listing.*;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;

final class SearchTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final Program program;
	private final List<Function> functions;
	private final EmbeddingDatabaseConfig config;

	SearchTask(EmbeddingBSimPlugin plugin, Program program, List<Function> functions,
			EmbeddingDatabaseConfig config) {
		super("Embedding BSim Search", true, true, false);
		this.plugin = plugin;
		this.program = program;
		this.functions = functions;
		this.config = config;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		try {
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			monitor.setMessage("Checking the model of the embedding server");
			ModelServerEmbeddingProvider server =
				ModelServerEmbeddingProvider.forSearch(config, plugin::createEmbeddingProvider);
			var snapshot = IdentityGuard.searchSnapshot(config);
			IdentityGuard.SearchCheck check = IdentityGuard.checkForSearch(config, server, monitor);
			plugin.offerReembed(config, IdentityGuard.report(config), monitor);
			List<BsimLikeFunction> payloads = new ArrayList<>();
			try (FunctionPayloadExtractor extractor = new FunctionPayloadExtractor(program)) {
				monitor.initialize(functions.size());
				ProgressEstimate eta = ProgressEstimate.start(functions.size());
				for (Function function : functions) {
					monitor.checkCancelled();
					eta.setMessage(monitor, "Decompiling query " + function.getName());
					payloads.add(extractor.extract(function, monitor));
					eta.increment(monitor);
				}
			}
			LinkedHashMap<String, StoredFunctionSearchSpec> specs =
				EmbeddingBSimPlugin.searchWindowSpecs(program);
			LinkedHashMap<String, BsimLikeResponse> responses = store.queryBySpecs(payloads,
				server, EmbeddingBSimPlugin.DEFAULT_MAX_MATCHES, specs, monitor);
			String subtitle = IdentityGuard.reportAfterSearch(config, server, check, snapshot)
					.lastServerDecision().map(IdentityText::subtitlePrefix).orElse("");
			SwingUtilities.invokeLater(() -> {
				EmbeddingBSimResultsProvider provider =
					new EmbeddingBSimResultsProvider(plugin, program, config, responses,
						subtitle);
				plugin.providers.add(provider);
			});
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (SearchQueryException e) {
			monitor.checkCancelled();
			SwingUtilities.invokeLater(() -> Msg.showError(this, plugin.getTool().getToolFrame(),
				"Embedding BSim Search Error", e.functionSearchMessage()));
		}
		catch (Exception e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, plugin.getTool().getToolFrame(),
				"Embedding BSim Search Error", "Unable to search embedding database", e));
		}
	}
}
