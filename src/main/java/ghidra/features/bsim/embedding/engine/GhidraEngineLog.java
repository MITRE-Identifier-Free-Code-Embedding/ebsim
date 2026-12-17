package ghidra.features.bsim.embedding.engine;

import java.util.logging.Level;

import ghidra.util.Msg;

/** Installs the Ghidra sink from an entry point running inside Ghidra. */
public final class GhidraEngineLog {
	private GhidraEngineLog() {}

	public static void install() {
		EngineLog.setSink((source, level, message, cause) -> {
			if (level == Level.WARNING) {
				Msg.warn(source, message, cause);
			}
			else {
				Msg.debug(source, message, cause);
			}
		});
	}
}
