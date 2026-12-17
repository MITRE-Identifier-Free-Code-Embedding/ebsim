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
import java.awt.Component;
import java.awt.Dialog.ModalityType;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GraphicsConfiguration;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.Window;
import java.text.DecimalFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;

public final class StoredFunctionPickerDialog extends JDialog {

	private static final int MAX_VISIBLE_ROWS = 5000;
	/** Smallest window height, so a few table rows stay visible below the controls. */
	private static final int MIN_HEIGHT = 320;
	private static final int GAP = 5;
	private static final DecimalFormat SCORE_FORMAT = new DecimalFormat("0.000000");

	private final List<StoredFunctionPreview> allPreviews;
	private final List<StoredFunctionPreview> rowPreviews = new ArrayList<>();
	private final Map<StoredFunctionPreviewKey, StoredFunctionPreview> topMatchCache;
	private final SelectionHandler selectionHandler;
	private final boolean hasSourceRecords;
	private final boolean canLimitToCurrentProgram;
	private final StoredFunctionSearchScope currentProgramScope;
	private final StoredFunctionSearchScope nonCurrentProgramScope;
	private final DefaultTableModel model;
	private final JTable table;
	private final TableRowSorter<DefaultTableModel> sorter;
	private final JTextField filterField = new JTextField(28);
	private final JSpinner minTokensSpinner = new JSpinner(new SpinnerNumberModel(0, 0, 100000, 1));
	private final JComboBox<MutualTopFilter> mutualFilterComboBox =
		new JComboBox<>(MutualTopFilter.values());
	private final JComboBox<RowMode> rowModeComboBox;
	private final JCheckBox currentProgramOnlyCheckBox;
	private final JButton searchButton = new JButton("Search");
	private final JLabel countLabel = new JLabel();
	private final JPanel filtersPanel =
		new JPanel(new WrappingFlowLayout(FlowLayout.LEFT, GAP, GAP));
	private final String databaseText;

	private String countText = "";

	public static StoredFunctionPickerDialog showWindow(Component parent,
			List<StoredFunctionPreview> allPreviews,
			boolean canLimitToCurrentProgram, String currentProgramExecutableMd5,
			Map<StoredFunctionPreviewKey, StoredFunctionPreview> topMatchCache,
			String databaseText,
			SelectionHandler selectionHandler) {
		StoredFunctionPickerDialog dialog =
			new StoredFunctionPickerDialog(parent, allPreviews, canLimitToCurrentProgram,
				currentProgramExecutableMd5, topMatchCache, databaseText, selectionHandler);
		dialog.setVisible(true);
		return dialog;
	}

	/** Package-private so the layout tests can build the dialog without showing it. */
	StoredFunctionPickerDialog(Component parent, List<StoredFunctionPreview> allPreviews,
			boolean canLimitToCurrentProgram, String currentProgramExecutableMd5,
			Map<StoredFunctionPreviewKey, StoredFunctionPreview> topMatchCache,
			String databaseText,
			SelectionHandler selectionHandler) {
		super(owner(parent), "Select Stored Query Function", ModalityType.MODELESS);
		this.allPreviews = List.copyOf(allPreviews);
		this.topMatchCache = Map.copyOf(topMatchCache);
		this.databaseText = databaseText == null ? "" : databaseText;
		this.selectionHandler = selectionHandler;
		this.canLimitToCurrentProgram = canLimitToCurrentProgram;
			this.currentProgramScope = canLimitToCurrentProgram ?
				StoredFunctionSearchScope.currentProgramPseudoC(currentProgramExecutableMd5) :
				StoredFunctionSearchScope.all();
			this.nonCurrentProgramScope = canLimitToCurrentProgram ?
				StoredFunctionSearchScope.allExceptCurrentProgramPseudoC(currentProgramExecutableMd5) :
				StoredFunctionSearchScope.all();
		this.hasSourceRecords = allPreviews.stream()
				.anyMatch(preview -> preview.function().origin() == FunctionOrigin.SOURCE_REPO);
		this.rowModeComboBox = new JComboBox<>(availableRowModes(canLimitToCurrentProgram));
		this.currentProgramOnlyCheckBox =
			new JCheckBox("Match against current program pseudo-C", canLimitToCurrentProgram);
		currentProgramOnlyCheckBox.setEnabled(canLimitToCurrentProgram);

		model = new DefaultTableModel(new Object[] {
			"Origin", "Function", "Tokens", "Container", "Location", "Language", "Name Source",
			"Top Match", "Top Similarity", "Mutual Top"
		}, 0) {
			@Override
			public boolean isCellEditable(int row, int column) {
				return false;
			}

			@Override
			public Class<?> getColumnClass(int columnIndex) {
				return columnIndex == 2 ? Integer.class : String.class;
			}
		};
		table = new JTable(model);
		table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
		table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
		leftAlignTableColumn(table, 2);
		sorter = new TableRowSorter<>(model);
		table.setRowSorter(sorter);

		buildRows();
		buildUi();
		updateModeControls();
		applyFilter();
		updateSearchButton();

		setDefaultCloseOperation(DISPOSE_ON_CLOSE);
		setSize(1080, 560);
		setLocationRelativeTo(parent);
	}

	@Override
	public void addNotify() {
		super.addNotify();
		updateMinimumSize();
	}

	/**
	 * Keeps the user from resizing the window below the minimum size its layouts report: the
	 * widest control on a row of its own plus every row that width needs, the wrapped Database
	 * line, the buttons, and at least {@link #MIN_HEIGHT} in all. It is recomputed each time
	 * the content is laid out, so it follows the window width and font, theme and label
	 * changes. It waits for the window peer because the frame insets read as zero until the
	 * peer exists, and it never exceeds the usable screen area.
	 */
	private void updateMinimumSize() {
		if (!isDisplayable()) {
			return;
		}
		Insets frame = getInsets();
		Dimension content = getRootPane().getMinimumSize();
		Dimension screen = usableScreenSize();
		Dimension minimum = new Dimension(
			Math.min(content.width + frame.left + frame.right, screen.width),
			Math.min(Math.max(content.height + frame.top + frame.bottom, MIN_HEIGHT),
				screen.height));
		if (!isMinimumSizeSet() || !minimum.equals(getMinimumSize())) {
			setMinimumSize(minimum);
		}
	}

	/** The screen size less the task bar, dock or menu bar. */
	private Dimension usableScreenSize() {
		GraphicsConfiguration configuration = getGraphicsConfiguration();
		Rectangle bounds = configuration.getBounds();
		Insets taken = getToolkit().getScreenInsets(configuration);
		return new Dimension(bounds.width - taken.left - taken.right,
			bounds.height - taken.top - taken.bottom);
	}

	private static Window owner(Component parent) {
		return parent == null ? null : SwingUtilities.getWindowAncestor(parent);
	}

	private static void leftAlignTableColumn(JTable table, int column) {
		DefaultTableCellRenderer renderer = new DefaultTableCellRenderer();
		renderer.setHorizontalAlignment(SwingConstants.LEFT);
		table.getColumnModel().getColumn(column).setCellRenderer(renderer);
	}

	private void buildRows() {
		model.setRowCount(0);
		rowPreviews.clear();
		StoredFunctionSearchScope rowScope = selectedRowScope();
		StoredFunctionSearchSpec rowSpec = selectedRowSpec();
		StoredFunctionSearchSpec matchSpec = selectedMatchSpec();
		String text = filterField.getText().trim().toLowerCase(Locale.ROOT);
		int minTokens = (Integer) minTokensSpinner.getValue();
		boolean hasMoreMatches = false;
		for (StoredFunctionPreview preview : allPreviews) {
			BsimLikeFunction function = preview.function();
			if (!rowScope.matches(function) || !rowSpec.matches(function)) {
				continue;
			}
			int tokens = FunctionCodeMetrics.tokenCount(function);
			if (tokens < minTokens) {
				continue;
			}
			StoredFunctionPreview displayPreview = cachedPreview(preview, matchSpec);
			StoredFunctionReciprocity.Status reciprocity =
				StoredFunctionReciprocity.status(preview, displayPreview, matchSpec.scope(),
					currentProgramScope, topMatchCache);
			if (!selectedMutualFilter().matches(reciprocity)) {
				continue;
			}
			if (!text.isBlank() && !searchableText(displayPreview, reciprocity).contains(text)) {
				continue;
			}
			if (rowPreviews.size() >= MAX_VISIBLE_ROWS) {
				hasMoreMatches = true;
				break;
			}
			rowPreviews.add(displayPreview);
			model.addRow(new Object[] {
				function.origin().displayName(),
				function.functionName(),
				tokens,
				containerText(function),
				locationText(function),
				function.architecture(),
				NameAuthority.label(function.canProvideName()),
				topMatchCellText(preview, displayPreview, matchSpec),
				topMatchSimilarityCellText(preview, displayPreview, matchSpec),
				reciprocity.label()
			});
		}
		if (hasMoreMatches) {
			countText = "Showing first " + rowPreviews.size() + " matching records";
		}
		else {
			countText = "Showing " + rowPreviews.size() + " matching records";
		}
		updateCountLabel();
	}

	private void buildUi() {
		// The controls wrap onto as many rows as the window width needs, and the panel
		// reports the height of those rows, so none is hidden under the Database line.
		// Each label stays on the same row as its control.
		filtersPanel.add(labeled("Rows:", rowModeComboBox));
		filtersPanel.add(labeled("Filter:", filterField));
		filtersPanel.add(labeled("Min tokens:", minTokensSpinner));
		filtersPanel.add(labeled("Mutual:", mutualFilterComboBox));
		filtersPanel.add(currentProgramOnlyCheckBox);
		filtersPanel.add(countLabel);

		JTextArea databaseLabel = new WrappedText("Database: " + databaseText);

		filterField.getDocument().addDocumentListener(new DocumentListener() {
			@Override
			public void insertUpdate(DocumentEvent e) {
				rebuildRowsAndSelection();
			}

			@Override
			public void removeUpdate(DocumentEvent e) {
				rebuildRowsAndSelection();
			}

			@Override
			public void changedUpdate(DocumentEvent e) {
				rebuildRowsAndSelection();
			}
		});
		rowModeComboBox.addActionListener(e -> rebuildRowsAndSelection());
		minTokensSpinner.addChangeListener(e -> rebuildRowsAndSelection());
		mutualFilterComboBox.addActionListener(e -> rebuildRowsAndSelection());
		currentProgramOnlyCheckBox.addActionListener(e -> rebuildRowsAndSelection());
		table.getSelectionModel().addListSelectionListener(e -> {
			if (!e.getValueIsAdjusting()) {
				updateSearchButton();
			}
		});
		table.addMouseListener(new java.awt.event.MouseAdapter() {
			@Override
			public void mouseClicked(java.awt.event.MouseEvent e) {
				if (e.getClickCount() == 2 && selectedRowFunction() != null) {
					acceptSelection();
				}
			}
		});

		JPanel buttons = new JPanel(new WrappingFlowLayout(FlowLayout.RIGHT, GAP, GAP));
		searchButton.addActionListener(e -> acceptSelection());
		JButton cancelButton = new JButton("Close");
		cancelButton.addActionListener(e -> dispose());
		buttons.add(searchButton);
		buttons.add(cancelButton);

		// The wrapping panels are direct NORTH and SOUTH children of the content pane:
		// BorderLayout sets their width before asking their preferred height, so the height
		// always matches the current width, with no second layout pass.
		JPanel panel = new JPanel(new BorderLayout()) {
			@Override
			protected void validateTree() {
				// Runs whenever anything in the content was resized or changed size, after
				// every child has been laid out at its current width.
				super.validateTree();
				updateMinimumSize();
			}
		};
		JPanel tableArea = new JPanel(new BorderLayout());
		tableArea.add(databaseLabel, BorderLayout.NORTH);
		tableArea.add(new JScrollPane(table), BorderLayout.CENTER);
		panel.add(filtersPanel, BorderLayout.NORTH);
		panel.add(tableArea, BorderLayout.CENTER);
		panel.add(buttons, BorderLayout.SOUTH);
		setContentPane(panel);
	}

	/** A label and its control, kept together on one row. */
	private static JPanel labeled(String text, JComponent control) {
		JLabel label = new JLabel(text);
		label.setLabelFor(control);
		JPanel pair = new JPanel(new BorderLayout(GAP, 0));
		pair.add(label, BorderLayout.WEST);
		pair.add(control, BorderLayout.CENTER);
		return pair;
	}

	private void applyFilter() {
		sorter.setRowFilter(null);
		if (table.getRowCount() > 0) {
			table.setRowSelectionInterval(0, 0);
		}
		updateSearchButton();
	}

	private void rebuildRowsAndSelection() {
		updateModeControls();
		buildRows();
		applyFilter();
	}

	private void updateSearchButton() {
		searchButton.setEnabled(selectedRowFunction() != null);
	}

	private void acceptSelection() {
		BsimLikeFunction selectedFunction = selectedRowFunction();
		if (selectedFunction != null && selectionHandler != null) {
			selectionHandler.accept(new Selection(selectedFunction, selectedMatchSpec()));
		}
	}

	private BsimLikeFunction selectedRowFunction() {
		int viewRow = table.getSelectedRow();
		if (viewRow < 0) {
			return null;
		}
		int modelRow = table.convertRowIndexToModel(viewRow);
		if (modelRow < 0 || modelRow >= rowPreviews.size()) {
			return null;
		}
		return rowPreviews.get(modelRow).function();
	}

	private StoredFunctionPreview cachedPreview(StoredFunctionPreview preview,
			StoredFunctionSearchSpec matchSpec) {
		return topMatchCache.getOrDefault(
			new StoredFunctionPreviewKey(preview.function().stableId(), matchSpec.cacheKey()),
			preview);
	}

	private String topMatchCellText(StoredFunctionPreview originalPreview,
			StoredFunctionPreview displayPreview, StoredFunctionSearchSpec matchSpec) {
		StoredFunctionPreviewKey key =
			new StoredFunctionPreviewKey(originalPreview.function().stableId(), matchSpec.cacheKey());
		if (!topMatchCache.containsKey(key)) {
			return "";
		}
		return topMatchText(displayPreview);
	}

	private String topMatchSimilarityCellText(StoredFunctionPreview originalPreview,
			StoredFunctionPreview displayPreview, StoredFunctionSearchSpec matchSpec) {
		StoredFunctionPreviewKey key =
			new StoredFunctionPreviewKey(originalPreview.function().stableId(), matchSpec.cacheKey());
		if (!topMatchCache.containsKey(key)) {
			return "";
		}
		return topMatchSimilarityText(displayPreview);
	}

	private void updateCountLabel() {
		countLabel.setText(countText);
	}

	private StoredFunctionSearchScope selectedRowScope() {
		return switch (selectedRowMode()) {
			case SOURCE_RECORDS -> StoredFunctionSearchScope.sourceRepo();
			case CURRENT_BINARY_PSEUDO_C -> currentProgramScope;
			case OTHER_BINARY_PSEUDO_C -> StoredFunctionSearchScope.pseudoCExceptProgram(
				currentProgramScope.currentProgramExecutableMd5());
			case NAME_SOURCES, ALL_RECORDS -> StoredFunctionSearchScope.all();
		};
	}

	private StoredFunctionSearchSpec selectedRowSpec() {
		return switch (selectedRowMode()) {
			case SOURCE_RECORDS -> StoredFunctionSearchSpec.sourceRepo();
			case CURRENT_BINARY_PSEUDO_C -> new StoredFunctionSearchSpec("Current binary pseudo-C",
				currentProgramScope, null, currentProgramScope.cacheKey());
			case OTHER_BINARY_PSEUDO_C -> StoredFunctionSearchSpec.otherBinaryPseudoC(
				currentProgramScope.currentProgramExecutableMd5());
			case NAME_SOURCES -> StoredFunctionSearchSpec.nameSources();
			case ALL_RECORDS -> StoredFunctionSearchSpec.allRecords();
		};
	}

	private StoredFunctionSearchSpec selectedMatchSpec() {
		return switch (selectedRowMode()) {
			case CURRENT_BINARY_PSEUDO_C -> new StoredFunctionSearchSpec("All non-current records",
				nonCurrentProgramScope, null, nonCurrentProgramScope.cacheKey());
			case SOURCE_RECORDS, ALL_RECORDS -> currentProgramOnlyCheckBox.isSelected() &&
				canLimitToCurrentProgram ?
				new StoredFunctionSearchSpec("Current program pseudo-C", currentProgramScope, null,
					currentProgramScope.cacheKey()) :
				StoredFunctionSearchSpec.allRecords();
			case NAME_SOURCES, OTHER_BINARY_PSEUDO_C -> currentProgramOnlyCheckBox.isSelected() &&
				canLimitToCurrentProgram ?
				new StoredFunctionSearchSpec("Current program pseudo-C", currentProgramScope, null,
					currentProgramScope.cacheKey()) :
				StoredFunctionSearchSpec.allRecords();
		};
	}

	private RowMode selectedRowMode() {
		Object selected = rowModeComboBox.getSelectedItem();
		return selected instanceof RowMode rowMode ? rowMode : RowMode.ALL_RECORDS;
	}

	private MutualTopFilter selectedMutualFilter() {
		Object selected = mutualFilterComboBox.getSelectedItem();
		return selected instanceof MutualTopFilter mutualFilter ? mutualFilter : MutualTopFilter.ALL;
	}

	private void updateModeControls() {
		boolean binaryRows = selectedRowMode() == RowMode.CURRENT_BINARY_PSEUDO_C;
		currentProgramOnlyCheckBox.setVisible(!binaryRows);
		currentProgramOnlyCheckBox.setEnabled(canLimitToCurrentProgram && !binaryRows);
		if (currentProgramOnlyCheckBox.getParent() != null) {
			currentProgramOnlyCheckBox.getParent().revalidate();
			currentProgramOnlyCheckBox.getParent().repaint();
		}
	}

	private RowMode[] availableRowModes(boolean canLimitToCurrentProgram) {
		List<RowMode> modes = new ArrayList<>();
		if (hasSourceRecords) {
			modes.add(RowMode.SOURCE_RECORDS);
		}
		modes.add(RowMode.NAME_SOURCES);
		if (canLimitToCurrentProgram) {
			modes.add(RowMode.CURRENT_BINARY_PSEUDO_C);
			modes.add(RowMode.OTHER_BINARY_PSEUDO_C);
		}
		modes.add(RowMode.ALL_RECORDS);
		return modes.toArray(new RowMode[0]);
	}

	private static String searchableText(StoredFunctionPreview preview,
			StoredFunctionReciprocity.Status reciprocity) {
		BsimLikeFunction function = preview.function();
		return (function.origin().displayName() + " " + function.functionName() + " " +
			FunctionCodeMetrics.tokenCount(function) + " " + containerText(function) + " " +
			locationText(function) + " " + function.architecture() + " " + function.repository() +
			" " + function.reference() + " " + function.filePath() +
			" " + topMatchText(preview) + " " + topMatchSimilarityText(preview) + " " +
			reciprocity.label() + " " + NameAuthority.label(function.canProvideName()))
					.toLowerCase(Locale.ROOT);
	}

	private static String topMatchText(StoredFunctionPreview preview) {
		if (!preview.hasTopMatch()) {
			return "No match";
		}
		return preview.topMatch().functionName();
	}

	private static String topMatchSimilarityText(StoredFunctionPreview preview) {
		if (!preview.hasTopMatch()) {
			return "";
		}
		return SCORE_FORMAT.format(preview.similarity());
	}

	private static String containerText(BsimLikeFunction function) {
		if (function.origin() == FunctionOrigin.SOURCE_REPO) {
			return function.repository().isBlank() ? function.executableName() : function.repository();
		}
		return function.executableName();
	}

	private static String locationText(BsimLikeFunction function) {
		if (function.origin() == FunctionOrigin.SOURCE_REPO) {
			String path = function.filePath().isBlank() ? function.sourceUri() : function.filePath();
			if (function.startLine() > 0) {
				return path + ":" + function.startLine();
			}
			return path;
		}
		return "0x" + Long.toUnsignedString(function.address(), 16);
	}

	/**
	 * Read-only text that wraps at whatever width its layout gives it. A wrapping JTextArea
	 * measures its lines at the size it last had, so before its first layout (size zero) it
	 * measures one character per line, and it reports its whole current width as its minimum,
	 * which would stop the window from narrowing. This one starts at its one-line size, so it
	 * is always measured at a real width, and its minimum is no width and every wrapped line.
	 */
	private static final class WrappedText extends JTextArea {

		WrappedText(String text) {
			super(text);
			setEditable(false);
			setOpaque(false);
			setLineWrap(true);
			setWrapStyleWord(true);
			setSize(getPreferredSize());
		}

		@Override
		public Dimension getMinimumSize() {
			return new Dimension(0, getPreferredSize().height);
		}
	}

	public record Selection(BsimLikeFunction function, StoredFunctionSearchSpec matchSpec) {
	}

	@FunctionalInterface
	public interface SelectionHandler {
		void accept(Selection selection);
	}

	private enum RowMode {
		SOURCE_RECORDS("Source records"),
		NAME_SOURCES("Name sources"),
		CURRENT_BINARY_PSEUDO_C("Current binary pseudo-C"),
		OTHER_BINARY_PSEUDO_C("Other binary pseudo-C"),
		ALL_RECORDS("All records");

		private final String label;

		RowMode(String label) {
			this.label = label;
		}

		@Override
		public String toString() {
			return label;
		}
	}

}
