package ghidra.features.bsim.embedding.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.framework.options.ToolOptions;

/**
 * Unit tests for {@link EbsimMcpOptions}' pure Options-to-{@link EbsimMcpConfig}
 * translation, and for its file-is-the-source-of-truth seams. These exercise a
 * standalone {@link ToolOptions} instance and {@link EbsimMcpManager#forTest}
 * directly; no live plugin/tool is needed.
 */
class EbsimMcpOptionsTest {

	@Test
	void toConfigMapsDefaultsWhenNothingSet() {
		ToolOptions options = new ToolOptions(EbsimMcpOptions.CATEGORY);

		EbsimMcpConfig cfg = EbsimMcpOptions.toConfig(options);

		assertEquals(EbsimMcpConfig.defaults(), cfg);
	}

	@Test
	void toConfigReflectsSetPort() {
		ToolOptions options = new ToolOptions(EbsimMcpOptions.CATEGORY);
		options.setInt(EbsimMcpOptions.OPTION_PORT, 9123);

		EbsimMcpConfig cfg = EbsimMcpOptions.toConfig(options);

		assertEquals(9123, cfg.port());
	}

	@Test
	void toConfigReflectsAllFields() {
		ToolOptions options = new ToolOptions(EbsimMcpOptions.CATEGORY);
		options.setString(EbsimMcpOptions.OPTION_HOST, "0.0.0.0");
		options.setInt(EbsimMcpOptions.OPTION_PORT, 9200);
		options.setBoolean(EbsimMcpOptions.OPTION_ENABLED, false);
		options.setBoolean(EbsimMcpOptions.OPTION_READ_ONLY, true);

		EbsimMcpConfig cfg = EbsimMcpOptions.toConfig(options);

		assertEquals("0.0.0.0", cfg.host());
		assertEquals(9200, cfg.port());
		assertFalse(cfg.enabled());
		assertTrue(cfg.readOnly());
	}

	@Test
	void seedCurrentValuesOverwritesStalePerToolValue() {
		ToolOptions options = new ToolOptions(EbsimMcpOptions.CATEGORY);
		// Simulate a value this tool persisted in an earlier session, before the file was
		// last edited -- registerOption() alone would leave this untouched.
		options.setInt(EbsimMcpOptions.OPTION_PORT, 1111);
		options.setBoolean(EbsimMcpOptions.OPTION_ENABLED, true);

		EbsimMcpConfig fileConfig = new EbsimMcpConfig("192.168.1.1", 9500, false, true);
		EbsimMcpOptions.seedCurrentValues(options, fileConfig);

		EbsimMcpConfig cfg = EbsimMcpOptions.toConfig(options);
		assertEquals(fileConfig, cfg, "seeded option values must match the file, not the stale prior value");
	}

	@Test
	void applyFileConfigToManagerUsesFileRegardlessOfManagersPriorConfig(@TempDir Path dir) {
		Path configFile = dir.resolve("ebsim-mcp.properties");
		new EbsimMcpConfig("127.0.0.1", 0, false, false).save(configFile);
		// The manager starts out enabled=true; the file says enabled=false. Since
		// applyFileConfigToManager() is the only path that sets the manager's active config
		// at startup, the file must win regardless of what the manager already had.
		var manager = EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);

		EbsimMcpOptions.applyFileConfigToManager(manager, configFile);
		manager.ensureStarted();

		assertFalse(manager.isRunning(), "manager must adopt the file's disabled setting, not its own prior config");
	}
}
