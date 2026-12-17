package ghidra.features.bsim.embedding.headless;

import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.EngineRunOptions;
import ghidra.features.bsim.embedding.engine.DownloadConsent;

public record HeadlessEngineOptions(boolean builtin, Path folder, boolean allowDownload) {
	public static HeadlessEngineOptions from(HeadlessArguments args, String command) {
		boolean builtin = args.has("engine");
		if (builtin) {
			if (!"builtin".equals(args.optional("engine", ""))) {
				throw new IllegalArgumentException("--engine accepts only \"builtin\"");
			}
			if (!"configure_db".equals(command.trim().toLowerCase(Locale.ROOT).replace('-', '_'))) {
				throw new IllegalArgumentException("--engine builtin requires --command configure_db");
			}
			for (String flag : List.of("server", "model", "dimension", "allow-custom-model", "api-key-env")) {
				if (args.has(flag)) {
					throw new IllegalArgumentException("--engine builtin cannot be combined with --" + flag);
				}
			}
		}
		Path folder = args.has("engine-folder") ? Path.of(args.require("engine-folder")) : null;
		if (folder != null && !folder.isAbsolute()) {
			throw new IllegalArgumentException("--engine-folder must be an absolute path");
		}
		return new HeadlessEngineOptions(builtin, folder, args.flag("allow-download"));
	}

	public EngineRunOptions runOptions() {
		return new EngineRunOptions(folder, allowDownload ? DownloadConsent.ALLOW : DownloadConsent.NEVER);
	}
}
