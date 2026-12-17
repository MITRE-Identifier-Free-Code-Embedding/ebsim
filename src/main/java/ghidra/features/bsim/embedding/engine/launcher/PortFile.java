package ghidra.features.bsim.embedding.engine.launcher;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Properties;
import java.util.regex.Pattern;

/** The launcher publishes this record after its engine is ready. */
public final class PortFile {
	public static final String FILE_NAME = "engine.properties";
	private static final int MAX_BYTES = 16 * 1024;
	private static final Pattern COMPONENT = Pattern.compile("[A-Za-z0-9._+-]+");
	private static final Pattern KEY = Pattern.compile("[A-Za-z0-9_-]+");
	private static final Pattern SHA256 = Pattern.compile("[a-f0-9]{64}");

	private PortFile() {
	}

	/** Model basename, SHA-256 and build ID describe the exact artifacts selected at launch. */
	public record Record(int port, String key, String modelFile, String modelSha256, String build,
			String device, long startedAtMillis, int idleMinutes, String launcherToken,
			boolean stopSupported) {
		public Record(int port, String key, String modelFile, String modelSha256, String build,
				String device, long startedAtMillis, int idleMinutes, String launcherToken) {
			this(port, key, modelFile, modelSha256, build, device, startedAtMillis, idleMinutes,
				launcherToken, false);
		}

		public Record {
			if (port < 1 || port > 65535 || !matches(KEY, key) ||
				!matches(COMPONENT, modelFile) || modelFile.endsWith(".") ||
				!matches(SHA256, modelSha256) || !matches(COMPONENT, build) ||
				device == null || device.isBlank() || startedAtMillis < 0 || idleMinutes < 0 ||
				!AliveLock.validToken(launcherToken)) {
				throw new IllegalArgumentException("Invalid engine port record");
			}
		}

		public boolean matchesArtifacts(String expectedFile, String expectedSha256, String expectedBuild) {
			return modelFile.equals(expectedFile) && modelSha256.equals(expectedSha256) &&
				build.equals(expectedBuild);
		}

		@Override
		public String toString() {
			return "PortFile.Record[port=" + port + "]";
		}
	}

	/**
	 * For clients outside the launcher JVM. Returns a record only when the same external
	 * launcher holds the lock before and after reading. An in-JVM holder yields no record.
	 */
	public static Optional<Record> readLive(Path file) {
		Path target = file.toAbsolutePath();
		Path dir = target.getParent();
		if (dir == null) {
			return Optional.empty();
		}
		return AliveLock.liveToken(dir, false).flatMap(token ->
			read(target).filter(record -> record.launcherToken().equals(token) &&
				AliveLock.liveToken(dir, false).filter(token::equals).isPresent()));
	}

	/** Validates the publication without resolving any path outside the bound directory. */
	public static Optional<Record> readLive(StopDirectory directory) throws IOException {
		var token = AliveLock.liveToken(directory);
		if (token.isEmpty()) {
			return Optional.empty();
		}
		try (var input = directory.input(FILE_NAME)) {
			var record = parse(input).filter(value -> value.launcherToken().equals(token.get()));
			return record.isPresent() && token.equals(AliveLock.liveToken(directory))
				? record : Optional.empty();
		}
		catch (NoSuchFileException e) {
			return Optional.empty();
		}
	}

	/** Rechecks an already validated endpoint's generation without reparsing its port record. */
	public static boolean hasLiveGeneration(Path file, String token) {
		return Files.isRegularFile(file, NOFOLLOW_LINKS) &&
			AliveLock.liveToken(file.toAbsolutePath().getParent(), false).filter(token::equals).isPresent();
	}

	/** Parses the file for diagnostics and tests. Clients must use readLive before contacting a port. */
	public static Optional<Record> read(Path file) {
		try {
			if (!Files.isRegularFile(file, NOFOLLOW_LINKS)) {
				return Optional.empty();
			}
			try (var input = Files.newInputStream(file, NOFOLLOW_LINKS)) {
				return parse(input);
			}
		}
		catch (IOException | SecurityException e) {
			return Optional.empty();
		}
	}

	private static Optional<Record> parse(InputStream input) throws IOException {
		try {
			byte[] text = input.readNBytes(MAX_BYTES + 1);
			if (text.length > MAX_BYTES) {
				return Optional.empty();
			}
			Properties props = new Properties();
			props.load(new StringReader(UTF_8.newDecoder().decode(ByteBuffer.wrap(text)).toString()));
			return Optional.of(new Record(Integer.parseInt(props.getProperty("port")),
				props.getProperty("key"), props.getProperty("modelFile"),
				props.getProperty("modelSha256"), props.getProperty("build"),
				props.getProperty("device"), Long.parseLong(props.getProperty("startedAtMillis")),
				Integer.parseInt(props.getProperty("idleMinutes")), props.getProperty("launcherToken"),
				"true".equals(props.getProperty("stopSupported"))));
		}
		catch (IllegalArgumentException e) {
			return Optional.empty();
		}
	}

	public static void write(Path file, Record record) throws IOException {
		Properties props = new Properties();
		props.setProperty("port", Integer.toString(record.port()));
		props.setProperty("key", record.key());
		props.setProperty("modelFile", record.modelFile());
		props.setProperty("modelSha256", record.modelSha256());
		props.setProperty("build", record.build());
		props.setProperty("device", record.device());
		props.setProperty("startedAtMillis", Long.toString(record.startedAtMillis()));
		props.setProperty("idleMinutes", Integer.toString(record.idleMinutes()));
		props.setProperty("launcherToken", record.launcherToken());
		if (record.stopSupported()) {
			props.setProperty("stopSupported", "true");
		}
		StringWriter text = new StringWriter();
		props.store(text, null);
		String content = text.toString();
		if (content.getBytes(UTF_8).length > MAX_BYTES) {
			throw new IOException("Engine port record is too large");
		}
		OwnerOnlyFiles.writeAtomically(file, content);
	}

	public static void delete(Path file) throws IOException {
		Files.deleteIfExists(file);
	}

	private static boolean matches(Pattern pattern, String value) {
		return value != null && pattern.matcher(value).matches();
	}
}
