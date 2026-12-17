package ghidra.features.bsim.embedding;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;

import java.util.*;

import javax.swing.SwingUtilities;

import ghidra.program.model.listing.*;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskMonitor;

final class ApplySourceMatchNamesTask extends Task {

	private final EmbeddingBSimPlugin plugin;
	private final Program program;
	private final EmbeddingDatabaseConfig config;
	private final SourceMatchNameOptions options;

	ApplySourceMatchNamesTask(EmbeddingBSimPlugin plugin, Program program,
			EmbeddingDatabaseConfig config, SourceMatchNameOptions options) {
		super("Embedding BSim Apply Stored Match Names", true, true, false);
		this.plugin = plugin;
		this.program = program;
		this.config = config;
		this.options = options;
	}

	@Override
	public void run(TaskMonitor monitor) throws CancelledException {
		try {
			List<Function> functions = new ArrayList<>();
			FunctionIterator iterator =
				program.getFunctionManager().getFunctionsNoStubs(true);
			while (iterator.hasNext()) {
				monitor.checkCancelled();
				functions.add(iterator.next());
			}
			List<Function> queryFunctions = new ArrayList<>();
			List<BsimLikeFunction> payloads = new ArrayList<>();
			int skippedExistingNames = 0;
			int skippedBinaryTokens = 0;
			try (FunctionPayloadExtractor extractor = new FunctionPayloadExtractor(program)) {
				monitor.initialize(functions.size());
				ProgressEstimate eta = ProgressEstimate.start(functions.size());
				for (Function function : functions) {
					monitor.checkCancelled();
					if (!options.overwriteExistingNames() && !EmbeddingBSimPlugin.hasDefaultFunctionName(function)) {
						skippedExistingNames++;
						eta.increment(monitor);
						continue;
					}
					eta.setMessage(monitor, "Decompiling " + function.getName());
					BsimLikeFunction payload = extractor.extract(function, monitor);
					if (FunctionCodeMetrics.tokenCount(payload) < options.minBinaryTokens()) {
						skippedBinaryTokens++;
						eta.increment(monitor);
						continue;
					}
					queryFunctions.add(function);
					payloads.add(payload);
					eta.increment(monitor);
				}
			}
			if (payloads.isEmpty()) {
				int skippedExisting = skippedExistingNames;
				int skippedTokens = skippedBinaryTokens;
				SwingUtilities.invokeLater(() -> Msg.showInfo(this, plugin.getTool().getToolFrame(),
						"Embedding BSim Apply Stored Match Names",
					"No current-program functions passed the pre-search filters.\n\n" +
						"Skipped existing non-default names: " + skippedExisting + "\n" +
						"Skipped by binary token filter: " + skippedTokens));
				return;
			}

				LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
				String currentProgramExecutableMd5 = FunctionPayloadExtractor.executableMd5(program);
				StoredFunctionSearchScope currentProgramScope =
					StoredFunctionSearchScope.currentProgramPseudoC(currentProgramExecutableMd5);
				StoredFunctionSearchSpec candidateSpec =
					options.sourceMode().toSearchSpec(currentProgramExecutableMd5);
				ModelServerEmbeddingProvider provider =
					ModelServerEmbeddingProvider.forSearch(config, plugin::createEmbeddingProvider);
				BsimLikeResponse response = store.query(payloads, provider,
					EmbeddingBSimPlugin.DEFAULT_MAX_MATCHES, candidateSpec, monitor);
				List<SourceMatchRename> renames;
			try (StoredFunctionTopMatchResolver resolver =
				options.mutualFilter() == MutualTopFilter.ALL ? null :
					store.createTopMatchResolver(monitor)) {
				renames = plugin.buildSourceMatchRenames(program, queryFunctions, response,
					currentProgramScope, resolver, options, monitor);
			}
			int skippedNoAllowedMatch = queryFunctions.size() - renames.size();
			SourceMatchRenameSummary summary = new SourceMatchRenameSummary(functions.size(),
				skippedExistingNames, skippedBinaryTokens, skippedNoAllowedMatch);
			if (renames.isEmpty()) {
				SwingUtilities.invokeLater(() -> Msg.showInfo(this, plugin.getTool().getToolFrame(),
						"Embedding BSim Apply Stored Match Names",
						"No stored matches passed the selected filters."));
				return;
			}
			List<List<SourceMatchRename>> selectedRenameHolder = new ArrayList<>(1);
			SwingUtilities.invokeAndWait(
				() -> selectedRenameHolder.add(
					plugin.chooseSourceMatchRenames(renames, summary, options)));
			List<SourceMatchRename> selectedRenames = selectedRenameHolder.get(0);
			if (selectedRenames == null) {
				return;
			}
			if (selectedRenames.isEmpty()) {
				SwingUtilities.invokeLater(() -> Msg.showInfo(this, plugin.getTool().getToolFrame(),
						"Embedding BSim Apply Stored Match Names",
						"No stored-match renames were selected."));
				return;
			}
				RenameApplyResult result = plugin.applyRenames(program, selectedRenames, monitor);
				if (!result.undoRecords().isEmpty()) {
					plugin.lastSourceMatchUndo = new SourceMatchUndoBatch(program, result.undoRecords());
				}
				plugin.clearHoverMatchCache();
				SwingUtilities.invokeLater(() -> Msg.showInfo(this, plugin.getTool().getToolFrame(),
						"Embedding BSim Apply Stored Match Names",
					"Renamed " + result.renamed() + " functions.\n" +
					"Unchecked candidates: " + (renames.size() - selectedRenames.size()) + "\n" +
					"Skipped unchanged names: " + result.unchanged() + "\n" +
					"Failed renames: " + result.failed() + "\n\n" +
						"Use BSim -> Embedding -> Undo Last Stored Match Names to restore this batch."));
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (SearchQueryException e) {
			monitor.checkCancelled();
			SwingUtilities.invokeLater(() -> Msg.showError(this, plugin.getTool().getToolFrame(),
				"Embedding BSim Apply Stored Match Names Error", e.getMessage()));
		}
		catch (Exception e) {
			SwingUtilities.invokeLater(() -> Msg.showError(this, plugin.getTool().getToolFrame(),
					"Embedding BSim Apply Stored Match Names Error",
					"Unable to apply stored match names", e));
		}
	}
}
