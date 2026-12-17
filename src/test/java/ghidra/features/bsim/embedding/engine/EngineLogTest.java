package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.junit.jupiter.api.Test;

import ghidra.util.DefaultErrorLogger;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;

class EngineLogTest {
	@Test
	void ghidraSinkSendsWarningsAndDebugOutputToMsg() throws Exception {
		var messages = new ArrayList<String>();
		var failure = new IOException("fixture");
		var field = Msg.class.getDeclaredField("errorLogger");
		field.setAccessible(true);
		var originalLogger = (ErrorLogger) field.get(null);
		var logger = new DefaultErrorLogger() {
			@Override
			public void warn(Object source, Object message, Throwable cause) {
				assertSame(EngineSettings.class, source);
				messages.add("warn " + message);
			}

			@Override
			public void debug(Object source, Object message, Throwable cause) {
				assertSame(EngineFiles.class, source);
				assertSame(failure, cause);
				messages.add("debug " + message);
			}
		};
		Msg.setErrorLogger(logger);
		try {
			GhidraEngineLog.install();
			EngineLog.warn(EngineSettings.class, "invalid setting", null);
			EngineLog.debug(EngineFiles.class, "artifact recheck", failure);
			assertEquals(List.of("warn invalid setting", "debug artifact recheck"), messages);
		}
		finally {
			EngineLog.useStandalone();
			Msg.setErrorLogger(originalLogger);
		}
	}

	@Test
	void standaloneSinkSendsWarningsAndDebugOutputToJul() {
		var records = new ArrayList<LogRecord>();
		var logger = Logger.getLogger(getClass().getName());
		var level = logger.getLevel();
		boolean useParents = logger.getUseParentHandlers();
		var handler = new Handler() {
			@Override
			public void publish(LogRecord record) { records.add(record); }

			@Override
			public void flush() {}

			@Override
			public void close() {}
		};
		logger.setLevel(Level.ALL);
		// Keep the fixture warning out of the console while it is captured here.
		logger.setUseParentHandlers(false);
		logger.addHandler(handler);
		try {
			EngineLog.useStandalone();
			var failure = new IOException("fixture");
			EngineLog.warn(getClass(), "invalid setting", null);
			EngineLog.debug(getClass(), "artifact recheck", failure);
			assertEquals(List.of(Level.WARNING, Level.FINE), records.stream().map(LogRecord::getLevel).toList());
			assertEquals(List.of("invalid setting", "artifact recheck"),
				records.stream().map(LogRecord::getMessage).toList());
			assertSame(failure, records.getLast().getThrown());
		}
		finally {
			logger.removeHandler(handler);
			logger.setLevel(level);
			logger.setUseParentHandlers(useParents);
		}
	}
}
