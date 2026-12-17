package ghidra.features.bsim.embedding.engine;

import java.util.logging.Level;
import java.util.logging.Logger;

/** Routes shared engine diagnostics to the host application's logger. */
final class EngineLog {
	@FunctionalInterface
	interface Sink {
		void log(Class<?> source, Level level, String message, Throwable cause);
	}

	private static final Sink STANDALONE =
		(source, level, message, cause) -> Logger.getLogger(source.getName()).log(level, message, cause);
	private static volatile Sink sink = STANDALONE;

	private EngineLog() {}

	static void useStandalone() {
		setSink(STANDALONE);
	}

	static void setSink(Sink selected) {
		sink = selected;
	}

	static void warn(Class<?> source, String message, Throwable cause) {
		sink.log(source, Level.WARNING, message, cause);
	}

	static void debug(Class<?> source, String message, Throwable cause) {
		sink.log(source, Level.FINE, message, cause);
	}
}
