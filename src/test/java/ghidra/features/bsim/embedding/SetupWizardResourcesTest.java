package ghidra.features.bsim.embedding;

import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SetupWizardResourcesTest {
	@Test
	void serveCommandQuotesTheAbsoluteWrapperAndJavaHomeForEachShell(@TempDir Path root) {
		Path module = root.resolve("Ghidra's extensions/BSimEmbedding");
		String javaHome = root.resolve("Ghidra's Java 25").toString();
		String posixJava = javaHome.replace("'", "'\\''");
		String posixWrapper = module.resolve("scripts/serve-embedding-model").toString()
			.replace("'", "'\\''");
		assertEquals("env JAVA_HOME='" + posixJava + "' '" + posixWrapper +
			"' --port auto --api-key generate", SetupWizardResources.serveCommand(module, javaHome, false));

		String powershellJava = javaHome.replace("'", "''");
		String powershellWrapper = module.resolve("scripts/serve-embedding-model.ps1").toString()
			.replace("'", "''");
		assertEquals("$env:JAVA_HOME = '" + powershellJava + "'; & '" + powershellWrapper +
			"' --port auto --api-key generate", SetupWizardResources.serveCommand(module, javaHome, true));
	}

	@Test
	void powerShellCommandDoublesEveryQuoteCharacterPowerShellAccepts(@TempDir Path root) {
		// PowerShell ends a single-quoted string at any of these four quote characters.
		Path module = root.resolve("Mike\u2019s \u2018tools\u201a and \u201b/BSimEmbedding");
		String command = SetupWizardResources.serveCommand(module, "C:\\Java", true);
		for (char quote : new char[] { '\u2018', '\u2019', '\u201a', '\u201b' }) {
			String single = String.valueOf(quote);
			assertTrue(command.contains(single + single), "unescaped " + Integer.toHexString(quote));
			assertFalse(command.replace(single + single, "").contains(single), "lone " + Integer.toHexString(quote));
		}
	}

	@Test
	void recipeLinkPrefersAReadableInstalledIndex(@TempDir Path module) throws Exception {
		var release = URI.create("https://example.test/releases");
		assertEquals(release, SetupWizardResources.recipeIndex(module, release));
		assertEquals(release, SetupWizardResources.recipeIndex(null, release));
		Path index = module.resolve("docs/deploy/README.md");
		Files.createDirectories(index);
		assertEquals(release, SetupWizardResources.recipeIndex(module, release));
		Files.delete(index);
		Files.writeString(index, "# Deployment");
		assertEquals(index.toUri(), SetupWizardResources.recipeIndex(module, release));
	}
}
