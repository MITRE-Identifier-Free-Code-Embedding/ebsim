package ghidra.features.bsim.embedding.util;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;


import ghidra.util.task.TaskMonitor;

public final class ProgressEstimate {

	private static final long MIN_ETA_COMPLETED = 2;
	private static final long MIN_ETA_ELAPSED_NANOS = 1_000_000_000L;

	private final long total;
	private final long startedNanos;
	private long completed;

	private ProgressEstimate(long total) {
		this.total = Math.max(0, total);
		this.startedNanos = System.nanoTime();
	}

	public static ProgressEstimate start(long total) {
		return new ProgressEstimate(total);
	}

	public void setMessage(TaskMonitor monitor, String message) {
		monitor.setMessage(message + suffix());
	}

	public void increment(TaskMonitor monitor) {
		increment(monitor, 1);
	}

	public void increment(TaskMonitor monitor, long amount) {
		completed += Math.max(0, amount);
		monitor.incrementProgress(amount);
	}

	private String suffix() {
		if (total < 1) {
			return "";
		}
		String progress = " (" + Math.min(completed, total) + "/" + total;
		String eta = etaText();
		if (!eta.isBlank()) {
			progress += ", ETA " + eta;
		}
		return progress + ")";
	}

	private String etaText() {
		if (completed < MIN_ETA_COMPLETED || completed >= total) {
			return "";
		}
		long elapsedNanos = System.nanoTime() - startedNanos;
		if (elapsedNanos < MIN_ETA_ELAPSED_NANOS) {
			return "";
		}
		long remaining = total - completed;
		long etaSeconds = Math.round((elapsedNanos / 1_000_000_000.0) * remaining / completed);
		if (etaSeconds < 1) {
			return "<1s";
		}
		return formatDuration(etaSeconds);
	}

	private static String formatDuration(long seconds) {
		long hours = seconds / 3600;
		long minutes = (seconds % 3600) / 60;
		long remainder = seconds % 60;
		if (hours > 0) {
			return hours + "h " + minutes + "m";
		}
		if (minutes > 0) {
			return minutes + "m " + remainder + "s";
		}
		return remainder + "s";
	}
}
