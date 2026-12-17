package ghidra.features.bsim.embedding.ui;

import java.awt.Component;
import java.util.List;
import java.util.Locale;

import javax.swing.SwingUtilities;

import docking.widgets.OptionDialog;
import ghidra.features.bsim.embedding.engine.ManifestFile;
import ghidra.util.task.CancelledListener;
import ghidra.util.task.TaskMonitor;

public final class ConsentText {
	private ConsentText() {}

	public static String describe(List<ManifestFile> files, long totalBytes) {
		var text = new StringBuilder("The built-in engine needs these files:\n\n");
		for (ManifestFile file : files) {
			text.append(file.name()).append(" (").append(size(file.size())).append(")\n");
		}
		return text.append("\nTotal: ").append(size(totalBytes))
			.append("\nNothing is downloaded unless you choose Download.").toString();
	}

	private static String size(long bytes) {
		return String.format(Locale.ROOT, "%.1f MB", bytes / 1_000_000.0);
	}

	public static boolean confirmDownload(Component parent, TaskMonitor monitor,
			List<ManifestFile> files, long totalBytes) {
		return IdentityText.onSwing(monitor, () -> {
			var dialog = new DownloadDialog(describe(files, totalBytes));
			CancelledListener close = () -> SwingUtilities.invokeLater(dialog::close);
			monitor.addCancelledListener(close);
			try {
				return !monitor.isCancelled() &&
					dialog.show(IdentityText.activeModalParent(parent)) == OptionDialog.OPTION_ONE &&
					!monitor.isCancelled();
			}
			finally {
				monitor.removeCancelledListener(close);
			}
		}, false);
	}

	private static final class DownloadDialog extends OptionDialog {
		DownloadDialog(String message) {
			super("Download Built-in Engine Files", message, "Download", QUESTION_MESSAGE,
				null, "Cancel");
		}
	}
}
