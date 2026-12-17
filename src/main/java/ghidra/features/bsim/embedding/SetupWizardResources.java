package ghidra.features.bsim.embedding;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;

final class SetupWizardResources {
	private SetupWizardResources() {
	}

	static String serveCommand(Path moduleRoot, String javaHome, boolean windows) {
		if (moduleRoot == null) {
			return "";
		}
		String wrapper = windows ? "serve-embedding-model.ps1" : "serve-embedding-model";
		String path = moduleRoot.toAbsolutePath().resolve("scripts").resolve(wrapper).toString();
		String flags = " --port auto --api-key generate";
		if (windows) {
			return "$env:JAVA_HOME = " + powerShellLiteral(javaHome) + "; & " +
				powerShellLiteral(path) + flags;
		}
		return "env JAVA_HOME=" + shellLiteral(javaHome) + " " + shellLiteral(path) + flags;
	}

	private static String shellLiteral(String value) {
		return "'" + value.replace("'", "'\\''") + "'";
	}

	/** PowerShell ends a single-quoted string at ', \u2018, \u2019, \u201a or \u201b; double each. */
	private static String powerShellLiteral(String value) {
		var quoted = new StringBuilder("'");
		for (char c : value.toCharArray()) {
			quoted.append(c);
			if (c == '\'' || c == '\u2018' || c == '\u2019' || c == '\u201a' || c == '\u201b') {
				quoted.append(c);
			}
		}
		return quoted.append('\'').toString();
	}

	static URI recipeIndex(Path moduleRoot, URI releasePage) {
		if (moduleRoot != null) {
			Path index = moduleRoot.resolve("docs/deploy/README.md");
			if (Files.isRegularFile(index) && Files.isReadable(index)) {
				return index.toUri();
			}
		}
		return releasePage;
	}
}
