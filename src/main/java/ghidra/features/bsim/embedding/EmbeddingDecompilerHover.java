package ghidra.features.bsim.embedding;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.NotRunningException;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

import javax.swing.*;

import docking.widgets.fieldpanel.field.Field;
import docking.widgets.fieldpanel.support.FieldLocation;
import ghidra.app.decompiler.ClangFuncNameToken;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.component.ClangTextField;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.decompiler.component.hover.DecompilerHoverService;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Decompiler-hover service that shows the closest non-current stored embedding matches for the
 * function name under the cursor. Owns its own bounded match cache and single-threaded worker.
 */
final class EmbeddingDecompilerHover implements DecompilerHoverService {

	private static final int PRIORITY = 30;
	private static final int HOVER_MAX_MATCHES = 5;
	private static final int HOVER_CACHE_LIMIT = 256;
	private static final int HOVER_WIDTH = 470;
	private static final int HOVER_HEIGHT = 390;
	private static final long STOPPED_ENGINE_CACHE_NANOS = TimeUnit.SECONDS.toNanos(3);

	private final EmbeddingBSimPlugin plugin;
	private volatile boolean enabled;
	private final ExecutorService hoverExecutor = Executors.newSingleThreadExecutor(r -> {
		Thread thread = new Thread(r, "Embedding BSim Decompiler Hover");
		thread.setDaemon(true);
		return thread;
	});
	private final Map<HoverMatchKey, HoverMatchResult> hoverMatchCache =
		Collections.synchronizedMap(new LinkedHashMap<>(64, 0.75f, true) {
			@Override
			protected boolean removeEldestEntry(Map.Entry<HoverMatchKey, HoverMatchResult> eldest) {
				return size() > HOVER_CACHE_LIMIT;
			}
		});
	private final ConcurrentMap<HoverMatchKey, CompletableFuture<HoverMatchResult>>
		hoverMatchFutures = new ConcurrentHashMap<>();
	private final AtomicLong hoverCacheVersion = new AtomicLong();
	private volatile JScrollPane hoverScrollPane;

	EmbeddingDecompilerHover(EmbeddingBSimPlugin plugin, boolean enabled) {
		this.plugin = plugin;
		this.enabled = enabled;
	}

	boolean isEnabled() {
		return enabled;
	}

	void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	void clearCache() {
		hoverMatchCache.clear();
		hoverMatchFutures.clear();
		hoverCacheVersion.incrementAndGet();
	}

	void dispose() {
		hoverExecutor.shutdownNow();
		clearCache();
	}

	@Override
	public int getPriority() {
		return PRIORITY;
	}

	@Override
	public void scroll(int amount) {
		JScrollPane scrollPane = hoverScrollPane;
		if (scrollPane == null) {
			return;
		}
		JScrollBar verticalBar = scrollPane.getVerticalScrollBar();
		verticalBar.setValue(verticalBar.getValue() + amount);
	}

	@Override
	public boolean hoverModeSelected() {
		return enabled;
	}

	@Override
	public JComponent getHoverComponent(Program program, ProgramLocation loc,
			FieldLocation fieldLoc, Field field) {
		return getDecompilerHoverComponent(program, loc, fieldLoc, field);
	}

	@Override
	public void componentHidden() {
		hoverScrollPane = null;
	}

	@Override
	public void componentShown() {
		// Nothing to initialize per popup.
	}

	private JComponent getDecompilerHoverComponent(Program program, ProgramLocation programLocation,
			FieldLocation fieldLocation, Field field) {
		if (!isEnabled() || program == null || fieldLocation == null ||
			plugin.currentTask != null) {
			return null;
		}
		Function function = getCurrentDecompilerFunctionForHover(program, fieldLocation, field);
		if (function == null) {
			return null;
		}
		EmbeddingDatabaseConfig config = plugin.getSavedConfig();
		if (config == null) {
			return null;
		}

		HoverMatchKey key = HoverMatchKey.from(config, function, hoverCacheVersion.get());
		HoverMatchResult cached = hoverMatchCache.get(key);
		if (cached != null) {
			if (!cached.expired(System.nanoTime())) {
				return buildHoverPanel(program, function, cached);
			}
			hoverMatchCache.remove(key, cached);
		}

		JComponent panel = buildHoverPanel(program, function, HoverMatchResult.loadingResult());
		CompletableFuture<HoverMatchResult> future = hoverMatchFutures.computeIfAbsent(key,
			k -> CompletableFuture.supplyAsync(
				() -> computeHoverMatches(program, function, config), hoverExecutor)
					.handle((result, throwable) -> {
						HoverMatchResult resolved =
							throwable == null ? result : HoverMatchResult.failed(throwable);
						if (k.cacheVersion() == hoverCacheVersion.get() && resolved.hasStore() &&
								(!resolved.failed() || resolved.retryAt().isPresent() ||
									!BuiltinAddress.isBuiltin(config.serverAddress()))) {
							hoverMatchCache.put(k, resolved);
						}
						return resolved;
					}));
		future.whenComplete((result, failure) -> hoverMatchFutures.remove(key, future));
		future.thenAccept(result -> SwingUtilities.invokeLater(() -> {
			if (key.cacheVersion() != hoverCacheVersion.get() || !panel.isDisplayable()) {
				return;
			}
			if (result.hasStore()) {
				fillHoverPanel(panel, program, function, result);
			}
			else {
				hideUnavailableHover(panel);
			}
		}));
		return panel;
	}

	private Function getCurrentDecompilerFunctionForHover(Program program, FieldLocation fieldLocation,
			Field field) {
		if (!(field instanceof ClangTextField clangField)) {
			return null;
		}
		ClangToken token = clangField.getToken(fieldLocation);
		if (!(token instanceof ClangFuncNameToken funcToken)) {
			return null;
		}
		if (funcToken.getPcodeOp() != null || funcToken.getMinAddress() != null) {
			return null;
		}
		Function function = funcToken.getHighFunction() == null ? null :
			funcToken.getHighFunction().getFunction();
		if (function == null) {
			function = DecompilerUtils.getFunction(program, funcToken);
		}
		return function != null && function.getProgram() == program ? function : null;
	}

	private HoverMatchResult computeHoverMatches(Program program, Function function,
			EmbeddingDatabaseConfig config) {
		try {
			if (!LocalEmbeddingBsimStore.isStore(config.directory())) {
				return HoverMatchResult.noStore();
			}
			ModelServerEmbeddingProvider provider =
				ModelServerEmbeddingProvider.forHover(config, plugin::createEmbeddingProvider);
			try (FunctionPayloadExtractor extractor = new FunctionPayloadExtractor(program)) {
				BsimLikeFunction query = extractor.extract(function, TaskMonitor.DUMMY);
				LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
				StoredFunctionSearchSpec spec =
					StoredFunctionSearchSpec.nameSourcesExceptCurrentProgramPseudoC(query.executableMd5());
				BsimLikeResponse response = store.query(List.of(query), provider,
					HOVER_MAX_MATCHES, spec, TaskMonitor.DUMMY);
				List<BsimLikeSimilarityNote> notes = response.result().isEmpty() ?
					List.of() : response.result().get(0).notes();
				return HoverMatchResult.success(query, notes);
			}
		}
		catch (SearchQueryException e) {
			return HoverMatchResult.failed(e);
		}
		catch (Exception e) {
			throw new CompletionException(e);
		}
	}

	static void hideUnavailableHover(JComponent panel) {
		panel.setVisible(false);
		if (SwingUtilities.getWindowAncestor(panel) instanceof JWindow popup) {
			popup.setVisible(false);
		}
	}

	private JComponent buildHoverPanel(Program program, Function function, HoverMatchResult result) {
		JComponent panel = new HoverPopupPanel();
		panel.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
		panel.setBackground(new Color(249, 251, 252));
		panel.setOpaque(true);
		panel.setPreferredSize(hoverPreferredSize());
		fillHoverPanel(panel, program, function, result);
		return panel;
	}

	private void fillHoverPanel(JComponent panel, Program program, Function function,
			HoverMatchResult result) {
		panel.removeAll();
		panel.setPreferredSize(hoverPreferredSize());
		JLabel title = new JLabel("<html><div style='width:" + (HOVER_WIDTH - 32) +
			"px'><b>Embedding matches</b><br/>" + htmlEscape(function.getName()) +
			"</div></html>");
		panel.add(title, BorderLayout.NORTH);

		JPanel body = new JPanel();
		body.setOpaque(false);
		body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
		if (result.loading()) {
			body.add(new JLabel("Computing closest non-current stored matches..."));
		}
		else if (result.failed()) {
			body.add(createHoverFailureText(result.errorMessage()));
		}
		else if (result.notes().isEmpty()) {
			body.add(new JLabel("No non-current stored matches were found."));
		}
		else {
			for (BsimLikeSimilarityNote note : result.notes()) {
				body.add(createHoverMatchRow(program, function, result.queryFunction(), note));
			}
		}
		JScrollPane scrollPane = new JScrollPane(body,
			ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
			ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
		scrollPane.setBorder(BorderFactory.createEmptyBorder());
		scrollPane.setOpaque(false);
		scrollPane.getViewport().setOpaque(false);
		scrollPane.getVerticalScrollBar().setUnitIncrement(18);
		hoverScrollPane = scrollPane;
		panel.add(scrollPane, BorderLayout.CENTER);
		panel.revalidate();
		panel.repaint();
		java.awt.Window window = SwingUtilities.getWindowAncestor(panel);
		if (window != null) {
			window.pack();
		}
	}

	private static Dimension hoverPreferredSize() {
		return new Dimension(HOVER_WIDTH, HOVER_HEIGHT);
	}

	static JComponent createHoverFailureText(String message) {
		JTextArea text = new JTextArea("Embedding hover search failed:\n" + message);
		text.setEditable(false);
		text.setFocusable(false);
		text.setOpaque(false);
		text.setFont(UIManager.getFont("Label.font"));
		text.setLineWrap(true);
		text.setWrapStyleWord(true);
		text.setAlignmentX(Component.LEFT_ALIGNMENT);
		// Measure within the popup, leaving room for its border and vertical scrollbar.
		text.setSize(HOVER_WIDTH - 46, 1);
		return text;
	}

	private JComponent createHoverMatchRow(Program program, Function function,
			BsimLikeFunction queryFunction, BsimLikeSimilarityNote note) {
		BsimLikeFunction match = note.function();
		JPanel row = new JPanel();
		row.setOpaque(false);
		row.setLayout(new BoxLayout(row, BoxLayout.Y_AXIS));
		row.setBorder(BorderFactory.createCompoundBorder(
			BorderFactory.createMatteBorder(1, 0, 0, 0, new Color(225, 230, 235)),
			BorderFactory.createEmptyBorder(8, 0, 8, 0)));
		row.setAlignmentX(Component.LEFT_ALIGNMENT);
		row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 160));

		JLabel name = new JLabel("<html><div style='width:" + (HOVER_WIDTH - 46) +
			"px'><b>" + htmlEscape(match.functionName()) +
			"</b> <span style='color:#69737d'>sim: " +
			String.format(Locale.ROOT, "%.4f", note.similarity()) +
			"</span></div></html>");
		JLabel detail = new JLabel("<html><div style='width:" + (HOVER_WIDTH - 46) +
			"px; color:#55616c'>" +
			htmlEscape(match.origin().displayName()) + " | " +
			htmlEscape(StoredMatchNameService.storedMatchContainer(match)) + " | " +
			htmlEscape(StoredMatchNameService.storedMatchLocation(match)) + " | Name source: " +
			htmlEscape(NameAuthority.label(match.canProvideName())) + "</div></html>");

		JButton rename = new JButton("Rename");
		rename.addActionListener(e -> confirmAndApplyHoverRename(program, function, queryFunction, note));
		JPanel buttonPanel = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT, 0, 0));
		buttonPanel.setOpaque(false);
		buttonPanel.setAlignmentX(Component.LEFT_ALIGNMENT);
		buttonPanel.add(rename);

		row.add(name);
		row.add(Box.createVerticalStrut(6));
		row.add(buttonPanel);
		row.add(Box.createVerticalStrut(5));
		row.add(detail);
		return row;
	}

	private void confirmAndApplyHoverRename(Program program, Function function,
			BsimLikeFunction queryFunction, BsimLikeSimilarityNote note) {
		BsimLikeFunction match = note.function();
		if (!match.canProvideName()) {
			Msg.showInfo(plugin, plugin.getTool().getToolFrame(), "Embedding BSim Rename",
				"This stored match is marked search-only and cannot provide a name.");
			return;
		}
		String newName = SourceMatchNameUtilities.uniqueNameForFunction(program, function,
			match.functionName(), new HashSet<>());
		if (newName.equals(function.getName())) {
			Msg.showInfo(plugin, plugin.getTool().getToolFrame(), "Embedding BSim Rename",
				"The selected stored match resolves to the current function name.");
			return;
		}
		String message = "Rename " + function.getName() + " to " + newName + "?\n\n" +
			"Match: " + match.functionName() + "\n" +
			"Source: " + match.origin().displayName() + " " + StoredMatchNameService.storedMatchContainer(match) + "\n" +
			"Similarity: " + String.format(Locale.ROOT, "%.6f", note.similarity());
		int result = JOptionPane.showConfirmDialog(plugin.getTool().getToolFrame(), message,
			"Confirm Embedding BSim Rename", JOptionPane.OK_CANCEL_OPTION,
			JOptionPane.WARNING_MESSAGE);
		if (result != JOptionPane.OK_OPTION) {
			return;
		}
		try {
			SourceMatchRename rename = new SourceMatchRename(function, queryFunction, match,
				note.similarity(), StoredFunctionReciprocity.Status.UNKNOWN, newName);
			RenameApplyResult applied =
				plugin.applyRenames(program, List.of(rename), TaskMonitor.DUMMY);
			if (!applied.undoRecords().isEmpty()) {
				plugin.lastSourceMatchUndo = new SourceMatchUndoBatch(program, applied.undoRecords());
			}
			clearCache();
			Msg.showInfo(plugin, plugin.getTool().getToolFrame(), "Embedding BSim Rename",
				"Renamed " + applied.renamed() + " function.\n" +
					"Use BSim -> Embedding -> Undo Last Stored Match Names to restore it.");
		}
		catch (Exception ex) {
			Msg.showError(plugin, plugin.getTool().getToolFrame(), "Embedding BSim Rename Error",
				"Unable to rename function from stored match", ex);
		}
	}

	private static String htmlEscape(String text) {
		if (text == null || text.isBlank()) {
			return "";
		}
		return text.replace("&", "&amp;")
				.replace("<", "&lt;")
				.replace(">", "&gt;");
	}

	private static String throwableMessage(Throwable throwable) {
		Throwable cause = throwable;
		while (cause instanceof CompletionException || cause instanceof ExecutionException) {
			if (cause.getCause() == null) {
				break;
			}
			cause = cause.getCause();
		}
		String message = cause.getMessage();
		if (message == null || message.isBlank()) {
			message = cause.getClass().getSimpleName();
		}
		return message;
	}

	private record HoverMatchKey(
		long cacheVersion,
		String databaseDirectory,
		String serverAddress,
		String modelId,
		int dimension,
		String executableMd5,
		long address,
		String functionName) {

		private static HoverMatchKey from(EmbeddingDatabaseConfig config, Function function,
				long cacheVersion) {
			return new HoverMatchKey(cacheVersion, config.directory().toAbsolutePath().toString(),
				config.serverAddress(), config.modelId(), config.dimension(),
				FunctionPayloadExtractor.executableMd5(function.getProgram()),
				function.getEntryPoint().getOffset(), function.getName(true));
		}
	}

	record HoverMatchResult(
		BsimLikeFunction queryFunction,
		List<BsimLikeSimilarityNote> notes,
		boolean loading,
		String errorMessage,
		OptionalLong retryAt) {

		HoverMatchResult {
			notes = notes == null ? List.of() : List.copyOf(notes);
			errorMessage = errorMessage == null ? "" : errorMessage;
		}

		private static HoverMatchResult loadingResult() {
			return new HoverMatchResult(null, List.of(), true, "", OptionalLong.empty());
		}

		static HoverMatchResult noStore() {
			return new HoverMatchResult(null, List.of(), false, "", OptionalLong.empty());
		}

		boolean hasStore() {
			return queryFunction != null || loading || failed();
		}

		private static HoverMatchResult success(BsimLikeFunction queryFunction,
				List<BsimLikeSimilarityNote> notes) {
			return new HoverMatchResult(queryFunction, notes, false, "", OptionalLong.empty());
		}

		private static HoverMatchResult failed(Throwable throwable) {
			return failed(throwable, System.nanoTime());
		}

		static HoverMatchResult failed(Throwable throwable, long now) {
			boolean stopped = throwable instanceof NotRunningException ||
				throwable.getCause() instanceof NotRunningException;
			OptionalLong retryAt = stopped ? OptionalLong.of(now + STOPPED_ENGINE_CACHE_NANOS) : OptionalLong.empty();
			return new HoverMatchResult(null, List.of(), false, throwableMessage(throwable), retryAt);
		}

		boolean expired(long now) {
			return retryAt.isPresent() && now - retryAt.getAsLong() >= 0;
		}

		private boolean failed() {
			return !errorMessage.isBlank();
		}
	}

	private static final class HoverPopupPanel extends JToolTip {
		private HoverPopupPanel() {
			setTipText("");
			setLayout(new BorderLayout(0, 8));
			setPreferredSize(hoverPreferredSize());
		}

		@Override
		public Dimension getPreferredSize() {
			return hoverPreferredSize();
		}
	}
}
