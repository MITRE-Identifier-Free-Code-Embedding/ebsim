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
	private final long programGeneration;

	ApplySourceMatchNamesTask(EmbeddingBSimPlugin plugin, Program program,
			EmbeddingDatabaseConfig config, SourceMatchNameOptions options, long programGeneration) {
		super("Embedding BSim Apply Stored Match Names", true, true, false);
		this.plugin = plugin;
		this.program = program;
		this.config = config;
		this.options = options;
		this.programGeneration = programGeneration;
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
					if (!options.overwriteExistingNames() &&
						!StoredMatchNameService.hasDefaultFunctionName(function)) {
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
			var nameService = new StoredMatchNameService();
			BsimLikeResponse response = nameService.queryRenameCandidates(store, payloads, provider,
				EmbeddingBSimPlugin.DEFAULT_MAX_MATCHES, candidateSpec, options, monitor);
			List<SourceMatchRename> renames = new ArrayList<>();
			try (StoredFunctionTopMatchResolver resolver =
				options.mutualFilter() == MutualTopFilter.ALL ? null :
					store.createTopMatchResolver(monitor)) {
				for (SourceMatchRename rename : nameService.buildSourceMatchRenames(program,
					queryFunctions, response, currentProgramScope, resolver, options, monitor)) {
					monitor.checkCancelled();
					SourceMatchRename reviewed = rename.forReview(options.overwriteExistingNames());
					if (reviewed != null) {
						renames.add(reviewed);
					}
				}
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
			monitor.checkCancelled();
			List<List<SourceMatchRename>> selectedRenameHolder = new ArrayList<>(1);
			SwingUtilities.invokeAndWait(() -> selectedRenameHolder.add(isProgramCurrent() ?
				plugin.chooseSourceMatchRenames(renames, summary, options) : null));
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
			applySelectedRenames(nameService, selectedRenames, renames.size() - selectedRenames.size(),
				monitor);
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

	private void applySelectedRenames(StoredMatchNameService nameService,
			List<SourceMatchRename> selectedRenames, int unchecked, TaskMonitor monitor)
			throws CancelledException {
		RenameApplyResult result = StoredMatchWriteTask.run(plugin.getTool().getToolFrame(),
			"Applying Stored Match Names", monitor,
			writeMonitor -> nameService.applyReviewedRenames(program, selectedRenames, writeMonitor,
				this::isProgramCurrent));
		plugin.clearHoverMatchCache();
		SwingUtilities.invokeLater(() -> {
			boolean canUndo = !result.undoRecords().isEmpty() && !program.isClosed();
			if (canUndo) {
				plugin.lastSourceMatchUndo = new SourceMatchUndoBatch(program, result.undoRecords());
			}
			if (!isProgramCurrent()) {
				return;
			}
			Msg.showInfo(this, plugin.getTool().getToolFrame(), "Embedding BSim Apply Stored Match Names",
				"Renamed " + result.renamed() + " functions.\n" +
				"Unchecked candidates: " + unchecked + "\n" +
				"Skipped unchanged names: " + result.unchanged() + "\n" +
				"Skipped changed functions or name conflicts: " + result.stale() + "\n" +
				"Failed renames: " + result.failed() + (canUndo ? "\n\n" +
					"Use BSim -> Embedding -> Undo Last Stored Match Names to restore this batch." : ""));
		});
	}

	private boolean isProgramCurrent() {
		return plugin.isRenameProgramCurrent(program, programGeneration);
	}
}
