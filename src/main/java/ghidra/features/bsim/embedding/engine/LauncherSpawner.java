package ghidra.features.bsim.embedding.engine;

import java.io.IOException;
import java.nio.file.Path;

/** Starts a launcher for the specification in a run folder. */
@FunctionalInterface
public interface LauncherSpawner {
	Process spawn(Path runDir) throws IOException;
}
