package ghidra.features.bsim.embedding.engine;

import java.util.Locale;

/** The host OS and architecture, using the manifest's names. */
public record Platform(String os, String arch) {
	public static Platform of(String osName, String osArch) {
		String arch = osArch.toLowerCase(Locale.ROOT);
		String normalizedArch = switch (arch) {
			case "aarch64" -> "arm64";
			case "amd64", "x86_64" -> "x64";
			default -> arch;
		};
		return new Platform(normalizeOs(osName), normalizedArch);
	}

	public static Platform current() {
		return of(System.getProperty("os.name"), System.getProperty("os.arch"));
	}

	static String normalizeOs(String osName) {
		String os = osName.toLowerCase(Locale.ROOT);
		if (os.startsWith("windows")) {
			return "windows";
		}
		return os.equals("mac os x") ? "macos" : os;
	}
}
