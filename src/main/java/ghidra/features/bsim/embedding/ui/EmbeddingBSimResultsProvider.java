package ghidra.features.bsim.embedding.ui;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.util.*;


import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.geom.Rectangle2D;
import java.text.DecimalFormat;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultStyledDocument;
import javax.swing.text.Highlighter;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

import docking.WindowPosition;
import docking.action.DockingActionIf;
import docking.action.builder.ActionBuilder;
import docking.actions.KeyBindingUtils;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidra.program.model.listing.Program;
import ghidra.util.HTMLUtilities;
import ghidra.util.HelpLocation;

/**
 * Displays embedding BSim search results.
 */
public final class EmbeddingBSimResultsProvider extends ComponentProviderAdapter {

	private static final String NAME = "Embedding BSim Results";
	private static final DecimalFormat SCORE_FORMAT = new DecimalFormat("0.000000");
	private static final SimpleAttributeSet META_LABEL_STYLE =
		attributes(Font.SANS_SERIF, 12, new Color(28, 33, 40), true, false);
	private static final SimpleAttributeSet META_STYLE =
		attributes(Font.SANS_SERIF, 12, new Color(50, 56, 64), false, false);
	/** Lines of context kept visible above the emphasized region when scrolling to it. */
	private static final int REGION_CONTEXT_LINES = 3;

	private final EmbeddingBSimPlugin plugin;
	private final Program program;
	private final EmbeddingDatabaseConfig config;
	private final LinkedHashMap<String, BsimLikeResponse> responses;
	private final DefaultTableModel model;
	private final String identitySubtitle;
	private final List<ResultRow> displayedRows = new ArrayList<>();
	private final JComponent component;
	private BsimLikeResponse response;
	private JTable table;
	private JComboBox<String> matchSourceComboBox;
	private JSpinner topNSpinner;
	private JSpinner minQueryTokensSpinner;
	private JSpinner minMatchTokensSpinner;
	private JCheckBox similarRegionCheckBox;
	private JTextPane queryDetailTextPane;
	private JTextPane matchDetailTextPane;
	private JButton previousRegionButton;
	private JButton nextRegionButton;
	private JLabel regionPositionLabel;
	private List<DockingActionIf> regionNavigationActions = List.of();
	private SimilarRegionNavigator regionNavigator = SimilarRegionNavigator.empty();
	private int queryCodeOffset;
	private int matchCodeOffset;
	private final List<Object> queryEmphasisTags = new ArrayList<>();
	private final List<Object> matchEmphasisTags = new ArrayList<>();

	public EmbeddingBSimResultsProvider(EmbeddingBSimPlugin plugin, Program program,
			EmbeddingDatabaseConfig config, BsimLikeResponse response) {
		this(plugin, program, config, response, NAME, "Embedding BSim");
	}

	public EmbeddingBSimResultsProvider(EmbeddingBSimPlugin plugin, Program program,
			EmbeddingDatabaseConfig config, BsimLikeResponse response, String title, String tabText) {
		this(plugin, program, config, singleResponse("All records", response), title, tabText);
	}

	public EmbeddingBSimResultsProvider(EmbeddingBSimPlugin plugin, Program program,
			EmbeddingDatabaseConfig config, LinkedHashMap<String, BsimLikeResponse> responses) {
		this(plugin, program, config, responses, NAME, "Embedding BSim");
	}

	public EmbeddingBSimResultsProvider(EmbeddingBSimPlugin plugin, Program program,
			EmbeddingDatabaseConfig config, LinkedHashMap<String, BsimLikeResponse> responses,
			String identitySubtitle) {
		this(plugin, program, config, responses, NAME, "Embedding BSim", identitySubtitle);
	}

	public EmbeddingBSimResultsProvider(EmbeddingBSimPlugin plugin, Program program,
			EmbeddingDatabaseConfig config, LinkedHashMap<String, BsimLikeResponse> responses,
			String title, String tabText) {
		this(plugin, program, config, responses, title, tabText, "");
	}

	private EmbeddingBSimResultsProvider(EmbeddingBSimPlugin plugin, Program program,
			EmbeddingDatabaseConfig config, LinkedHashMap<String, BsimLikeResponse> responses,
			String title, String tabText, String identitySubtitle) {
		super(plugin.getTool(), NAME, plugin.getName());
		this.plugin = plugin;
		this.program = program;
		this.config = config;
		this.identitySubtitle = identitySubtitle;
		this.responses = new LinkedHashMap<>(responses);
		if (this.responses.isEmpty()) {
			throw new IllegalArgumentException("at least one result response is required");
		}
		this.response = this.responses.values().iterator().next();
		this.model = createTableModel();
		this.component = buildComponent();

		setWindowGroup("bsim.embedding.results");
		setDefaultWindowPosition(WindowPosition.WINDOW);
		setTitle(title);
		updateSubtitle();
		setTabText(tabText);
		setWindowMenuGroup("BSim");
		setHelpLocation(new HelpLocation(plugin.getName(), "Embedding_BSim_Results"));
		setTransient();

		tool.addComponentProvider(this, true);
		createRegionNavigationActions();
	}

	/**
	 * Local actions, so they are rebindable under Key Bindings and only fire while this window
	 * has focus; elsewhere F3 keeps its usual Ghidra meaning. They stay enabled even when there
	 * are no regions (stepping is then a no-op), because a disabled local action would let the
	 * key fall through to a global binding for the same key, such as Repeat Memory Search.
	 */
	private void createRegionNavigationActions() {
		DockingActionIf next = new ActionBuilder("Next Similar Region", plugin.getName())
				.description("Step to the next matched similar region pair")
				.keyBinding("F3")
				.onAction(c -> showNextRegion())
				.buildAndInstallLocal(this);
		DockingActionIf previous = new ActionBuilder("Previous Similar Region", plugin.getName())
				.description("Step to the previous matched similar region pair")
				.keyBinding("shift F3")
				.onAction(c -> showPreviousRegion())
				.buildAndInstallLocal(this);

		regionNavigationActions = List.of(next, previous);
	}

	private void handleDeferredRegionKey(KeyEvent event) {
		int keyCode = event.getKeyCode();
		if ((event.getModifiersEx() & ~InputEvent.SHIFT_DOWN_MASK) != 0 ||
			keyCode == KeyEvent.VK_TAB || keyCode == KeyEvent.VK_ESCAPE ||
			MenuSelectionManager.defaultManager().getSelectedPath().length != 0) {
			return;
		}

		KeyStroke stroke = KeyStroke.getKeyStrokeForEvent(event);
		if (regionNavigationActions.stream().anyMatch(action -> stroke.equals(action.getKeyBinding()))) {
			// Bypass the text-component deferral and let docking handle this press and its release.
			KeyBindingUtils.retargetEvent(table, event);
		}
	}

	private static LinkedHashMap<String, BsimLikeResponse> singleResponse(String label,
			BsimLikeResponse response) {
		LinkedHashMap<String, BsimLikeResponse> responses = new LinkedHashMap<>();
		responses.put(label, response);
		return responses;
	}

	public Program getProgram() {
		return program;
	}

	@Override
	public JComponent getComponent() {
		return component;
	}

	@Override
	public void closeComponent() {
		super.closeComponent();
		plugin.providerClosed(this);
	}

	private DefaultTableModel createTableModel() {
		return new DefaultTableModel(new Object[] {
			"Query Function", "Query Location", "Query Tokens", "Match Function", "Match Location",
			"Match Tokens", "Origin", "Container", "Language", "Name Source", "Similarity"
		}, 0) {
			@Override
			public boolean isCellEditable(int row, int column) {
				return false;
			}

			@Override
			public Class<?> getColumnClass(int columnIndex) {
				return switch (columnIndex) {
					case 2, 5 -> Integer.class;
					default -> String.class;
				};
			}
		};
	}

	private JComponent buildComponent() {
		table = new JTable(model);
		table.setAutoCreateRowSorter(true);
		table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
		table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
		leftAlignTableColumn(table, 2);
		leftAlignTableColumn(table, 5);
		table.getSelectionModel().addListSelectionListener(e -> {
			if (!e.getValueIsAdjusting()) {
				showSelectedFunction();
			}
		});

		queryDetailTextPane = createDetailTextPane();
		matchDetailTextPane = createDetailTextPane();

		int maxNotes = Math.max(1, maxNotesPerQuery());
		int initialTopN = Math.min(10, maxNotes);
		topNSpinner = new JSpinner(new SpinnerNumberModel(initialTopN, 1, maxNotes, 1));
		topNSpinner.addChangeListener(e -> rebuildRows());
		minQueryTokensSpinner = new JSpinner(new SpinnerNumberModel(0, 0, 100000, 1));
		minQueryTokensSpinner.addChangeListener(e -> rebuildRows());
		minMatchTokensSpinner = new JSpinner(new SpinnerNumberModel(0, 0, 100000, 1));
		minMatchTokensSpinner.addChangeListener(e -> rebuildRows());

		JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT));
		if (responses.size() > 1) {
			matchSourceComboBox =
				new JComboBox<>(responses.keySet().toArray(new String[0]));
			matchSourceComboBox.addActionListener(e -> {
				BsimLikeResponse selected =
					responses.get((String) matchSourceComboBox.getSelectedItem());
				if (selected != null && selected != response) {
					response = selected;
					resetTopNSpinner();
					rebuildRows();
				}
			});
			controls.add(new JLabel("Matches:"));
			controls.add(matchSourceComboBox);
		}
		controls.add(new JLabel("Top N per query:"));
		controls.add(topNSpinner);
		controls.add(new JLabel("Min query tokens:"));
		controls.add(minQueryTokensSpinner);
		controls.add(new JLabel("Min match tokens:"));
		controls.add(minMatchTokensSpinner);
		similarRegionCheckBox = new JCheckBox("Similar regions", true);
		similarRegionCheckBox.addActionListener(e -> showSelectedFunction());
		controls.add(similarRegionCheckBox);
		previousRegionButton = new JButton("Previous");
		previousRegionButton.setToolTipText("Previous similar region (Shift+F3)");
		previousRegionButton.addActionListener(e -> showPreviousRegion());
		nextRegionButton = new JButton("Next");
		nextRegionButton.setToolTipText("Next similar region (F3)");
		nextRegionButton.addActionListener(e -> showNextRegion());
		regionPositionLabel = new JLabel();
		controls.add(previousRegionButton);
		controls.add(nextRegionButton);
		controls.add(regionPositionLabel);
		updateRegionNavigationControls();

		JScrollPane queryScrollPane = detailScrollPane(queryDetailTextPane);
		JScrollPane matchScrollPane = detailScrollPane(matchDetailTextPane);
		JSplitPane detailSplitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, queryScrollPane,
			matchScrollPane);
		detailSplitPane.setResizeWeight(0.5);
		detailSplitPane.setContinuousLayout(true);

		JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table),
			detailSplitPane);
		splitPane.setResizeWeight(0.68);
		splitPane.setContinuousLayout(true);

		JPanel panel = new JPanel(new BorderLayout());
		if (identitySubtitle.isEmpty()) {
			panel.add(controls, BorderLayout.NORTH);
		}
		else {
			JLabel identityBanner = new JLabel(identitySubtitle);
			identityBanner.putClientProperty("html.disable", true);
			identityBanner.setBorder(BorderFactory.createEmptyBorder(4, 6, 0, 6));
			identityBanner.setMinimumSize(new Dimension(0, identityBanner.getPreferredSize().height));
			identityBanner.setToolTipText("<html><div style='width: 440px'>" +
				HTMLUtilities.escapeHTML(identitySubtitle) + "</div></html>");
			JPanel header = new JPanel(new BorderLayout());
			header.add(identityBanner, BorderLayout.NORTH);
			header.add(controls, BorderLayout.CENTER);
			panel.add(header, BorderLayout.NORTH);
		}
		panel.add(splitPane, BorderLayout.CENTER);
		rebuildRows();
		return panel;
	}

	private static void leftAlignTableColumn(JTable table, int column) {
		DefaultTableCellRenderer renderer = new DefaultTableCellRenderer();
		renderer.setHorizontalAlignment(SwingConstants.LEFT);
		table.getColumnModel().getColumn(column).setCellRenderer(renderer);
	}

	private JTextPane createDetailTextPane() {
		JTextPane pane = new JTextPane() {
			@Override
			protected void processKeyEvent(KeyEvent event) {
				// Swing gets the first chance at text commands. Docking handles modified keys.
				super.processKeyEvent(event);
				if (!event.isConsumed() && event.getID() == KeyEvent.KEY_PRESSED) {
					handleDeferredRegionKey(event);
				}
			}
		};
		pane.setEditable(false);
		pane.setBackground(new Color(250, 250, 248));
		pane.setMargin(new Insets(8, 10, 8, 10));
		pane.putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
		return pane;
	}

	private JScrollPane detailScrollPane(JTextPane pane) {
		JScrollPane scrollPane = new JScrollPane(pane);
		scrollPane.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
		scrollPane.setVerticalScrollBarPolicy(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED);
		return scrollPane;
	}

	private void resetTopNSpinner() {
		int maxNotes = Math.max(1, maxNotesPerQuery());
		int current = Math.min((Integer) topNSpinner.getValue(), maxNotes);
		topNSpinner.setModel(new SpinnerNumberModel(current, 1, maxNotes, 1));
	}

	private int maxNotesPerQuery() {
		int max = 0;
		for (BsimLikeSimilarityResult result : response.result()) {
			max = Math.max(max, result.notes().size());
		}
		return max;
	}

	private void rebuildRows() {
		int topN = (Integer) topNSpinner.getValue();
		int minQueryTokens = (Integer) minQueryTokensSpinner.getValue();
		int minMatchTokens = (Integer) minMatchTokensSpinner.getValue();
		displayedRows.clear();
		model.setRowCount(0);

		for (BsimLikeSimilarityResult result : response.result()) {
			int queryTokens = FunctionCodeMetrics.tokenCount(result.base());
			if (queryTokens < minQueryTokens) {
				continue;
			}
			int count = 0;
			for (BsimLikeSimilarityNote note : result.notes()) {
				if (count >= topN) {
					break;
				}
				int matchTokens = FunctionCodeMetrics.tokenCount(note.function());
				if (matchTokens < minMatchTokens) {
					continue;
				}
				count++;
				ResultRow row = new ResultRow(result.base(), note, queryTokens, matchTokens);
				displayedRows.add(row);
				model.addRow(new Object[] {
					row.query().functionName(),
					locationText(row.query()),
					row.queryTokens(),
					row.match().functionName(),
					locationText(row.match()),
					row.matchTokens(),
					row.match().origin().displayName(),
					containerText(row.match()),
					row.match().architecture(),
					NameAuthority.label(row.match().canProvideName()),
					SCORE_FORMAT.format(row.note().similarity())
				});
			}
		}

		updateSubtitle();
		if (model.getRowCount() > 0) {
			table.setRowSelectionInterval(0, 0);
		}
		else {
			clearDetail();
		}
	}

	private void updateSubtitle() {
		String sourceLabel = matchSourceComboBox == null ? "" :
			matchSourceComboBox.getSelectedItem() + ": ";
		setSubTitle(sourceLabel + model.getRowCount() + " shown of " +
			response.totalmatch() + " matches, " + response.totalfunc() + " queries | DB: " +
			config.directory().toAbsolutePath());
	}

	private void showSelectedFunction() {
		int viewRow = table.getSelectedRow();
		if (viewRow < 0) {
			clearDetail();
			return;
		}
		int modelRow = table.convertRowIndexToModel(viewRow);
		if (modelRow < 0 || modelRow >= displayedRows.size()) {
			clearDetail();
			return;
		}
		ResultRow row = displayedRows.get(modelRow);
		renderDetail(row);
	}

	private void clearDetail() {
		resetRegionNavigation(SimilarRegionNavigator.empty());
		queryDetailTextPane.setDocument(new DefaultStyledDocument());
		matchDetailTextPane.setDocument(new DefaultStyledDocument());
	}

	private void renderDetail(ResultRow row) {
		resetRegionNavigation(SimilarRegionNavigator.empty());
		DefaultStyledDocument queryDocument = new DefaultStyledDocument();
		DefaultStyledDocument matchDocument = new DefaultStyledDocument();
		List<CodeDisplayStyler.HighlightedRegion> regions = List.of();
		CodeDocumentRange queryBodyRange;
		CodeDocumentRange matchBodyRange;
		try {
			queryBodyRange = appendFunctionDetail(queryDocument, "Query", row.query(), null);
			matchBodyRange =
				appendFunctionDetail(matchDocument, "Match", row.match(), row.note().similarity());
			if (similarRegionCheckBox.isSelected()) {
				regions = CodeDisplayStyler.applySimilarRegionHighlights(queryDocument,
					queryBodyRange.documentOffset(), queryBodyRange.code(), matchDocument,
					matchBodyRange.documentOffset(), matchBodyRange.code());
			}
		}
		catch (BadLocationException e) {
			queryDetailTextPane.setText(fallbackFunctionDetail("Query", row.query(), null));
			matchDetailTextPane.setText(
				fallbackFunctionDetail("Match", row.match(), row.note().similarity()));
			queryDetailTextPane.setCaretPosition(0);
			matchDetailTextPane.setCaretPosition(0);
			return;
		}
		queryDetailTextPane.setDocument(queryDocument);
		matchDetailTextPane.setDocument(matchDocument);
		queryDetailTextPane.setCaretPosition(0);
		matchDetailTextPane.setCaretPosition(0);
		queryCodeOffset = queryBodyRange.documentOffset();
		matchCodeOffset = matchBodyRange.documentOffset();
		resetRegionNavigation(new SimilarRegionNavigator(regions));
	}

	/** Drops any emphasized pair and installs {@code navigator} with no region selected. */
	private void resetRegionNavigation(SimilarRegionNavigator navigator) {
		clearRegionEmphasis();
		regionNavigator = navigator;
		updateRegionNavigationControls();
	}

	private void showNextRegion() {
		if (regionNavigator.count() > 0) {
			showRegion(regionNavigator.next());
		}
	}

	private void showPreviousRegion() {
		if (regionNavigator.count() > 0) {
			showRegion(regionNavigator.previous());
		}
	}

	private void showRegion(Optional<CodeDisplayStyler.HighlightedRegion> region) {
		clearRegionEmphasis();
		region.ifPresent(current -> {
			emphasize(queryDetailTextPane, queryEmphasisTags, queryCodeOffset,
				current.pair().left(), current.color());
			emphasize(matchDetailTextPane, matchEmphasisTags, matchCodeOffset,
				current.pair().right(), current.color());
		});
		updateRegionNavigationControls();
	}

	private void updateRegionNavigationControls() {
		boolean hasRegions = regionNavigator.count() > 0;
		previousRegionButton.setEnabled(hasRegions);
		nextRegionButton.setEnabled(hasRegions);
		regionPositionLabel.setText(regionNavigator.positionLabel());
	}

	private void clearRegionEmphasis() {
		removeEmphasis(queryDetailTextPane, queryEmphasisTags);
		removeEmphasis(matchDetailTextPane, matchEmphasisTags);
	}

	private static void removeEmphasis(JTextPane pane, List<Object> tags) {
		if (tags.isEmpty()) {
			return;
		}
		Highlighter highlighter = pane.getHighlighter();
		for (Object tag : tags) {
			highlighter.removeHighlight(tag);
		}
		tags.clear();
		pane.repaint();
	}

	/**
	 * Emphasizes {@code range} (relative to the code body at {@code codeOffset}) and scrolls it
	 * into view with some context above. Skipped when the range starts past the end of the
	 * document, as it can for a truncated body.
	 */
	private static void emphasize(JTextPane pane, List<Object> tags, int codeOffset,
			SimilarRegionMatcher.TextRange range, Color color) {
		int length = pane.getDocument().getLength();
		int start = codeOffset + range.start();
		int end = Math.min(codeOffset + range.end(), length);
		if (start < 0 || start >= end) {
			return;
		}
		RegionEmphasisPainter painter = new RegionEmphasisPainter(color, start, end);
		Highlighter highlighter = pane.getHighlighter();
		try {
			tags.add(highlighter.addHighlight(start, end, painter.backdrop()));
			tags.add(highlighter.addHighlight(start, end, painter));
		}
		catch (BadLocationException e) {
			return;
		}
		pane.repaint();
		scrollToRegionStart(pane, start);
	}

	private static void scrollToRegionStart(JTextPane pane, int start) {
		Rectangle2D startView;
		try {
			startView = pane.modelToView2D(start);
		}
		catch (BadLocationException e) {
			return;
		}
		if (startView == null) {
			return;
		}
		pane.scrollRectToVisible(regionScrollTarget((int) Math.floor(startView.getY()),
			(int) Math.ceil(startView.getHeight()), pane.getVisibleRect().height,
			pane.getHeight()));
	}

	/**
	 * Rectangle to pass to {@code scrollRectToVisible} so the region's first line, with
	 * {@link #REGION_CONTEXT_LINES} lines of context above it, lands at the top of the viewport
	 * whichever direction the view moves. The rectangle is exactly as tall as the viewport,
	 * because a shorter one is only scrolled far enough to become visible (for a downward move,
	 * that leaves the region at the bottom edge). It is clamped to the document.
	 */
	static Rectangle regionScrollTarget(int regionTop, int lineHeight, int viewportHeight,
			int documentHeight) {
		int top = Math.max(0, regionTop - REGION_CONTEXT_LINES * lineHeight);
		int height = Math.max(1, Math.min(viewportHeight, documentHeight - top));
		return new Rectangle(0, top, 1, height);
	}

	private CodeDocumentRange appendFunctionDetail(StyledDocument document, String heading,
			BsimLikeFunction function, Double similarity) throws BadLocationException {
		append(document, heading + "\n", META_LABEL_STYLE);
		appendMetadataLine(document, "Origin", function.origin().displayName());
		appendMetadataLine(document, "Function", function.functionName());
		appendMetadataLine(document, "Location", locationText(function));
		if (function.origin() == FunctionOrigin.SOURCE_REPO) {
			appendMetadataLine(document, "Repository", function.repository());
			appendMetadataLine(document, "Reference", function.reference());
			appendMetadataLine(document, "Source URI", function.sourceUri());
			appendMetadataLine(document, "Path", function.filePath());
			appendMetadataLine(document, "Lines", function.startLine() + "-" + function.endLine());
			appendMetadataLine(document, "Language", function.architecture());
		}
		else {
			appendMetadataLine(document, "Executable", function.executableName());
			appendMetadataLine(document, "MD5", function.executableMd5());
			appendMetadataLine(document, "Architecture", function.architecture());
			appendMetadataLine(document, "Compiler", function.compiler());
		}
		if (similarity != null) {
			appendMetadataLine(document, "Similarity", SCORE_FORMAT.format(similarity));
		}
		appendMetadataLine(document, "Tokens", Integer.toString(FunctionCodeMetrics.tokenCount(function)));
		appendMetadataLine(document, "Name source",
			NameAuthority.label(function.canProvideName()));
		append(document, "\n" + bodyHeading(function) + ":\n", META_LABEL_STYLE);
		int codeOffset = document.getLength();
		String code = function.displayBody();
		CodeDisplayStyler.appendHighlightedCode(document, code);
		return new CodeDocumentRange(codeOffset, code);
	}

	private void appendMetadataLine(StyledDocument document, String label, String value)
			throws BadLocationException {
		append(document, label + ": ", META_LABEL_STYLE);
		append(document, value + "\n", META_STYLE);
	}

	private static void append(StyledDocument document, String text, SimpleAttributeSet style)
			throws BadLocationException {
		document.insertString(document.getLength(), text, style);
	}

	private static SimpleAttributeSet attributes(String family, int size, Color color, boolean bold,
			boolean italic) {
		SimpleAttributeSet attributes = new SimpleAttributeSet();
		StyleConstants.setFontFamily(attributes, family);
		StyleConstants.setFontSize(attributes, size);
		StyleConstants.setForeground(attributes, color);
		StyleConstants.setBold(attributes, bold);
		StyleConstants.setItalic(attributes, italic);
		return attributes;
	}

	private String fallbackDetail(ResultRow row) {
		return fallbackFunctionDetail("Query", row.query(), null) + "\n\n" +
			fallbackFunctionDetail("Match", row.match(), row.note().similarity());
	}

	private String fallbackFunctionDetail(String heading, BsimLikeFunction function,
			Double similarity) {
		StringBuilder builder = new StringBuilder();
		builder.append(heading).append("\n")
				.append("Origin: ").append(function.origin().displayName()).append("\n")
				.append("Function: ").append(function.functionName()).append("\n")
				.append("Location: ").append(locationText(function)).append("\n")
				.append("Container: ").append(containerText(function)).append("\n")
				.append("Language: ").append(function.architecture()).append("\n")
				.append("Tokens: ").append(FunctionCodeMetrics.tokenCount(function)).append("\n")
				.append("Name source: ")
				.append(NameAuthority.label(function.canProvideName())).append("\n");
		if (similarity != null) {
			builder.append("Similarity: ").append(SCORE_FORMAT.format(similarity)).append("\n");
		}
		builder.append("\n").append(bodyHeading(function)).append(":\n")
				.append(function.displayBody());
		return builder.toString();
	}

	private String toAddressText(long address) {
		return "0x" + Long.toUnsignedString(address, 16);
	}

	private String locationText(BsimLikeFunction function) {
		if (function.origin() == FunctionOrigin.SOURCE_REPO) {
			String path = function.filePath().isBlank() ? function.sourceUri() : function.filePath();
			if (function.startLine() > 0) {
				return path + ":" + function.startLine();
			}
			return path;
		}
		return toAddressText(function.address());
	}

	private String containerText(BsimLikeFunction function) {
		if (function.origin() == FunctionOrigin.SOURCE_REPO) {
			return function.repository().isBlank() ? function.executableName() : function.repository();
		}
		return function.executableName();
	}

	private String bodyHeading(BsimLikeFunction function) {
		return function.origin() == FunctionOrigin.SOURCE_REPO ? "Stored source" :
			"Stored pseudo-C used for ingest/query";
	}

	private record ResultRow(
		BsimLikeFunction query,
		BsimLikeSimilarityNote note,
		int queryTokens,
		int matchTokens) {
		private BsimLikeFunction match() {
			return note.function();
		}
	}

	private record CodeDocumentRange(int documentOffset, String code) {
	}
}
