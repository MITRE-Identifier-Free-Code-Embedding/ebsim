package ghidra.features.bsim.embedding.ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Dialog.ModalityType;
import java.awt.FlowLayout;
import java.io.IOException;
import java.util.List;
import java.util.function.Consumer;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.ProjectDefaultDatabaseSpec;
import ghidra.features.bsim.embedding.core.FunctionOrigin;
import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.identity.DatabaseIdentity;
import ghidra.features.bsim.embedding.identity.IdentityReport;
import ghidra.features.bsim.embedding.identity.RebuildScope;
import ghidra.features.bsim.embedding.store.EmbeddingDataSource;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.util.Msg;

public final class EmbeddingDatabaseStatusDialog extends JDialog {

	public static void showDialog(Component parent, EmbeddingDatabaseConfig config,
			ProjectDefaultDatabaseSpec projectDefault, List<EmbeddingDataSource> sources,
			String currentProgramName, String currentProgramMd5, IdentityReport identity,
			Consumer<RebuildScope> rebuild, Consumer<Component> showEngine) {
		EmbeddingDatabaseStatusDialog dialog =
			new EmbeddingDatabaseStatusDialog(parent, config, projectDefault, sources,
				currentProgramName, currentProgramMd5, identity, rebuild, showEngine);
		dialog.setVisible(true);
	}

	private EmbeddingDatabaseStatusDialog(Component parent, EmbeddingDatabaseConfig config,
			ProjectDefaultDatabaseSpec projectDefault, List<EmbeddingDataSource> sources,
			String currentProgramName, String currentProgramMd5, IdentityReport identity,
			Consumer<RebuildScope> rebuild, Consumer<Component> showEngine) {
		super(SwingUtilities.getWindowAncestor(parent), "Embedding BSim Database Status",
			ModalityType.MODELESS);
		setContentPane(buildContent(config, projectDefault, sources, currentProgramName,
			currentProgramMd5, identity, rebuild, showEngine));
		setDefaultCloseOperation(DISPOSE_ON_CLOSE);
		setSize(980, 520);
		setLocationRelativeTo(parent);
	}

	private JComponent buildContent(EmbeddingDatabaseConfig config,
			ProjectDefaultDatabaseSpec projectDefault, List<EmbeddingDataSource> sources,
			String currentProgramName, String currentProgramMd5, IdentityReport identity,
			Consumer<RebuildScope> rebuild, Consumer<Component> showEngine) {
		JPanel panel = new JPanel(new BorderLayout(8, 8));
		panel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
		panel.add(summaryPanel(config, projectDefault, sources, currentProgramName,
			currentProgramMd5, identity),
			BorderLayout.NORTH);
		panel.add(new JScrollPane(sourceTable(sources)), BorderLayout.CENTER);

		JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
		if (BuiltinAddress.isBuiltin(config.serverAddress())) {
			JButton engine = new JButton("Built-in engine...");
			engine.addActionListener(e -> showEngine.accept(this));
			buttons.add(engine);
		}
		boolean idle = identity.lockFile().isEmpty();
		buttons.add(rebuildButton("Rebuild vectors...", RebuildScope.ALL_ROWS, idle, rebuild));
		if (identity.database().kind() == DatabaseIdentity.Kind.LEGACY_DIFFERING) {
			buttons.add(rebuildButton("Re-embed " + identity.database().scan().differing() +
				" functions...", RebuildScope.DIFFERING_ROWS, idle, rebuild));
		}
		if (identity.backupPresent()) {
			JButton delete = new JButton("Delete backup");
			delete.setEnabled(idle);
			delete.addActionListener(e -> deleteBackup(config, delete));
			buttons.add(delete);
		}
		JButton close = new JButton("Close");
		close.addActionListener(e -> dispose());
		buttons.add(close);
		panel.add(buttons, BorderLayout.SOUTH);
		return panel;
	}

	private JButton rebuildButton(String label, RebuildScope scope, boolean enabled,
			Consumer<RebuildScope> rebuild) {
		JButton button = new JButton(label);
		button.setEnabled(enabled);
		button.addActionListener(e -> {
			dispose();
			rebuild.accept(scope);
		});
		return button;
	}

	private void deleteBackup(EmbeddingDatabaseConfig config, JButton button) {
		if (JOptionPane.showConfirmDialog(this,
			"Delete the previous vectors in " + LocalEmbeddingBsimStore.BACKUP_FILE_NAME + "?",
			"Delete backup", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) !=
			JOptionPane.OK_OPTION) {
			return;
		}
		try {
			LocalEmbeddingBsimStore.deleteBackup(config.directory());
			button.setVisible(false);
		}
		catch (IOException e) {
			Msg.showError(this, this, "Delete backup", "Unable to delete the backup. " + e.getMessage());
		}
	}

	private JComponent summaryPanel(EmbeddingDatabaseConfig config,
			ProjectDefaultDatabaseSpec projectDefault, List<EmbeddingDataSource> sources,
			String currentProgramName, String currentProgramMd5, IdentityReport identity) {
		JTextArea text = new JTextArea();
		text.setEditable(false);
		text.setOpaque(false);
		text.setLineWrap(true);
		text.setWrapStyleWord(true);
		text.setText(summaryText(config, projectDefault, sources, currentProgramName,
			currentProgramMd5, identity));
		JScrollPane summary = new JScrollPane(text);
		summary.setBorder(BorderFactory.createEmptyBorder());
		summary.setPreferredSize(new Dimension(900, 165));
		return summary;
	}

	private static String summaryText(EmbeddingDatabaseConfig config,
			ProjectDefaultDatabaseSpec projectDefault, List<EmbeddingDataSource> sources,
			String currentProgramName, String currentProgramMd5, IdentityReport identity) {
		int functions = sources.stream().mapToInt(EmbeddingDataSource::functionCount).sum();
		int nameSources = sources.stream().mapToInt(EmbeddingDataSource::nameAuthorityCount).sum();
		StringBuilder builder = new StringBuilder();
		builder.append("Database: ").append(config.directory().toAbsolutePath()).append("\n")
				.append("Project default: ").append(projectDefaultText(config, projectDefault))
				.append("\n")
				.append("Server: ").append(serverText(config.serverAddress())).append("\n")
				.append("Model: ").append(config.modelId()).append("  Dimension: ")
				.append(config.dimension()).append("\n")
				.append("Identity: ").append(IdentityText.statusLine(identity)).append("\n");
		if (BuiltinAddress.isBuiltin(config.serverAddress())) {
			identity.lastServerDecision().ifPresent(decision ->
				builder.append("Server check: ").append(decision.message()).append("\n"));
		}
		builder.append("Stored data sources: ").append(sources.size()).append("  Functions: ")
				.append(functions).append("  Name sources: ").append(nameSources);
		if (!currentProgramMd5.isBlank()) {
			int currentCount = sources.stream()
					.filter(source -> source.origin() == FunctionOrigin.GHIDRA_PSEUDO_C &&
						source.executableMd5().equals(currentProgramMd5))
					.mapToInt(EmbeddingDataSource::functionCount)
					.sum();
			builder.append("\nCurrent program: ").append(currentProgramName).append(" (")
					.append(currentProgramMd5).append(") - ");
			if (currentCount > 0) {
				builder.append("present with ").append(currentCount).append(" stored functions");
			}
			else {
				builder.append("not present in this database yet");
			}
		}
		builder.append("\n\nName sources are records allowed to provide proposed names. ")
				.append("Search-only records remain available for semantic comparison.");
		return builder.toString();
	}

	private static String serverText(String serverAddress) {
		if (!BuiltinAddress.isBuiltin(serverAddress)) {
			return serverAddress;
		}
		try {
			BuiltinAddress address = BuiltinAddress.parse(serverAddress);
			return "Built-in engine (" + address.quant() + ", " + address.contextTokens() + "-token context)";
		}
		catch (IllegalArgumentException e) {
			return "Built-in engine (invalid configuration)";
		}
	}

	private static String projectDefaultText(EmbeddingDatabaseConfig config,
			ProjectDefaultDatabaseSpec projectDefault) {
		if (projectDefault == null) {
			return "not set";
		}
		String status = projectDefault.matches(config) ? "matches active database" :
			"differs from active database";
		return projectDefault.databaseDirectory().toAbsolutePath() + " (" + status + ")";
	}

	private static JTable sourceTable(List<EmbeddingDataSource> sources) {
		DefaultTableModel model = new DefaultTableModel(new Object[] {
			"Origin", "Container", "Reference / MD5", "Source URI", "Functions", "Name Sources"
		}, 0) {
			@Override
			public boolean isCellEditable(int row, int column) {
				return false;
			}

			@Override
			public Class<?> getColumnClass(int columnIndex) {
				return switch (columnIndex) {
					case 4, 5 -> Integer.class;
					default -> String.class;
				};
			}
		};
		for (EmbeddingDataSource source : sources) {
			model.addRow(new Object[] {
				source.origin().displayName(),
				container(source),
				reference(source),
				source.sourceUri(),
				source.functionCount(),
				source.nameAuthorityCount()
			});
		}
		JTable table = new JTable(model);
		table.setAutoCreateRowSorter(true);
		table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
		return table;
	}

	private static String container(EmbeddingDataSource source) {
		if (source.origin() == FunctionOrigin.GHIDRA_PSEUDO_C) {
			return source.executableName();
		}
		return source.repository();
	}

	private static String reference(EmbeddingDataSource source) {
		if (source.origin() == FunctionOrigin.GHIDRA_PSEUDO_C) {
			return source.executableMd5();
		}
		return source.reference();
	}
}
