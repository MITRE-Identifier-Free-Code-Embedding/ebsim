package ghidra.features.bsim.embedding.engine.launcher;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;

/** Private handoff from a client to the published launcher for a single generation. */
public final class StopRequest {
	private static final String FILE_NAME = "stop.request";
	private static final String COMPLETED = "stop.completed";

	private StopRequest() {}

	public static void write(StopDirectory directory, String token) throws IOException {
		if (!AliveLock.validToken(token)) {
			throw new IOException("Invalid engine stop request.");
		}
		directory.writeAtomically(FILE_NAME, token.getBytes(US_ASCII));
	}

	static void complete(Path runDir, String token) throws IOException {
		try (var directory = StopDirectory.open(runDir)) {
			directory.writeAtomically(COMPLETED, token.getBytes(US_ASCII));
		}
	}

	public enum Status { WAITING, CONFIRMED, UNKNOWN }

	public static Status observe(StopDirectory directory, String token) throws IOException {
		if (AliveLock.liveToken(directory).filter(token::equals).isPresent()) {
			return Status.WAITING;
		}
		try (var input = directory.input(COMPLETED)) {
			return token.equals(new String(input.readNBytes(token.length() + 1), US_ASCII))
				? Status.CONFIRMED : Status.UNKNOWN;
		}
		catch (NoSuchFileException e) {
			return Status.UNKNOWN;
		}
	}

	static boolean matches(Path runDir, String token) {
		Path request = runDir.resolve(FILE_NAME);
		if (!Files.isRegularFile(request, NOFOLLOW_LINKS)) {
			return false;
		}
		try (var input = Files.newInputStream(request, NOFOLLOW_LINKS)) {
			return token.equals(new String(input.readNBytes(token.length() + 1), US_ASCII));
		}
		catch (IOException e) {
			return false;
		}
	}

	static void clear(Path runDir) throws IOException {
		Files.deleteIfExists(runDir.resolve(FILE_NAME));
	}
}
