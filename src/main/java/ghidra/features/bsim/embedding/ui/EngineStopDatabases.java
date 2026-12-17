package ghidra.features.bsim.embedding.ui;

import java.io.IOException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.features.bsim.embedding.config.ProjectDefaultDatabaseSpec;
import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.engine.EngineStop;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;

/** Read-only discovery from the invoking tool's known folders and project default. */
final class EngineStopDatabases {
	record Matches(List<Path> directories, boolean incomplete) {}

	private EngineStopDatabases() {}

	static Matches find(EngineStop.Target target, List<Path> directories, Path projectSpec) {
		Map<Path, String> addresses = new LinkedHashMap<>();
		boolean incomplete = false;
		for (Path directory : directories) {
			try {
				Path physical = directory.toRealPath();
				if (!addresses.containsKey(physical)) {
					addresses.put(physical, LocalEmbeddingBsimStore.readMetadata(physical).serverAddress());
				}
			}
			catch (IOException | IllegalArgumentException | SecurityException e) {
				incomplete = true;
			}
		}
		if (projectSpec != null) {
			try {
				var project = ProjectDefaultDatabaseSpec.load(projectSpec);
				Path directory = project.databaseDirectory();
				try {
					directory = directory.toRealPath();
					if (!addresses.containsKey(directory)) {
						addresses.put(directory, LocalEmbeddingBsimStore.readMetadata(directory).serverAddress());
					}
				}
				catch (IOException | IllegalArgumentException | SecurityException e) {
					incomplete = true;
					addresses.putIfAbsent(directory.toAbsolutePath().normalize(), project.serverAddress());
				}
			}
			catch (NoSuchFileException e) {
				// Projects can exist without an EBSim default.
			}
			catch (IOException | IllegalArgumentException | SecurityException e) {
				incomplete = true;
			}
		}

		var matches = new ArrayList<Path>();
		for (var entry : addresses.entrySet()) {
			if (BuiltinAddress.isBuiltin(entry.getValue())) {
				try {
					var address = BuiltinAddress.parse(entry.getValue());
					String suffix = "-" + address.quant() + "-c" + address.contextTokens() + "-f";
					int index = target.configKey().lastIndexOf(suffix);
					if (index >= 0 && target.configKey().substring(index + suffix.length()).matches("[0-9]+")) {
						matches.add(entry.getKey());
					}
				}
				catch (IllegalArgumentException e) {
					incomplete = true;
				}
			}
		}
		return new Matches(List.copyOf(matches), incomplete);
	}
}
