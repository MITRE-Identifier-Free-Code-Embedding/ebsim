package ghidra.features.bsim.embedding.engine;

import java.nio.file.Path;

/** Reports the number of bytes present for the current download. */
@FunctionalInterface
public interface ProgressListener {
	void progress(String fileName, long done, long total);

	default void unpacking() {}

	default void starting() {}

	default void fingerprinting() {}

	/** Reports an owned launcher. The engine keeps its command pipe open through startup. */
	default void launcherStarted(Process launcher, Path runDir) {}

	/** Allows an interactive cancellation to discard its unfinished transfer. */
	default boolean keepPartialDownloadOnCancel() {
		return true;
	}
}
