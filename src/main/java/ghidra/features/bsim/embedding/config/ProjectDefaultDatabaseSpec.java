package ghidra.features.bsim.embedding.config;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import java.util.Properties;

public final class ProjectDefaultDatabaseSpec {

	public static final String FILE_SUFFIX = ".embedding-bsim.properties";
	private static final String VERSION = "1";

	private final Path specFile;
	private final Path databaseDirectory;
	private final String serverAddress;
	private final String modelId;
	private final int dimension;

	private ProjectDefaultDatabaseSpec(Path specFile, Path databaseDirectory,
			String serverAddress, String modelId, int dimension) {
		this.specFile = Objects.requireNonNull(specFile, "specFile").toAbsolutePath();
		this.databaseDirectory =
			Objects.requireNonNull(databaseDirectory, "databaseDirectory").toAbsolutePath();
		this.serverAddress = Objects.requireNonNull(serverAddress, "serverAddress").trim();
		this.modelId = modelId == null ? "" : modelId.trim();
		this.dimension = dimension;
		if (this.serverAddress.isBlank()) {
			throw new IllegalArgumentException("serverAddress must not be blank");
		}
		if (this.dimension < 1) {
			throw new IllegalArgumentException("dimension must be positive");
		}
	}

	public static ProjectDefaultDatabaseSpec fromConfig(Path specFile, EmbeddingDatabaseConfig config) {
		return new ProjectDefaultDatabaseSpec(specFile, config.directory(), config.serverAddress(),
			config.modelId(), config.dimension());
	}

	public static ProjectDefaultDatabaseSpec load(Path specFile) throws IOException {
		Properties properties = new Properties();
		try (Reader reader = Files.newBufferedReader(specFile, StandardCharsets.UTF_8)) {
			properties.load(reader);
		}
		String version = properties.getProperty("version", "").trim();
		if (!VERSION.equals(version)) {
			throw new IOException("Unsupported project default database spec version: " + version);
		}
		String directory = properties.getProperty("databaseDirectory", "").trim();
		String server = properties.getProperty("serverAddress", "").trim();
		String model = properties.getProperty("modelId", "").trim();
		String dimensionText = properties.getProperty("dimension", "").trim();
		if (directory.isBlank() || server.isBlank() || dimensionText.isBlank()) {
			throw new IOException("Project default database spec is missing required fields");
		}
		try {
			return new ProjectDefaultDatabaseSpec(specFile, Path.of(directory), server, model,
				Integer.parseInt(dimensionText));
		}
		catch (NumberFormatException e) {
			throw new IOException("Project default database dimension is invalid: " + dimensionText,
				e);
		}
	}

	public void save() throws IOException {
		Path parent = specFile.getParent();
		if (parent != null) {
			Files.createDirectories(parent);
		}
		Properties properties = new Properties();
		properties.setProperty("version", VERSION);
		properties.setProperty("databaseDirectory", databaseDirectory.toString());
		properties.setProperty("serverAddress", serverAddress);
		properties.setProperty("modelId", modelId);
		properties.setProperty("dimension", Integer.toString(dimension));
		try (Writer writer = Files.newBufferedWriter(specFile, StandardCharsets.UTF_8)) {
			properties.store(writer, "Embedding BSim project default database");
		}
	}

	public EmbeddingDatabaseConfig toConfig() {
		return new EmbeddingDatabaseConfig(databaseDirectory, serverAddress, modelId, dimension);
	}

	public boolean matches(EmbeddingDatabaseConfig config) {
		if (config == null) {
			return false;
		}
		return normalized(databaseDirectory).equals(normalized(config.directory())) &&
			serverAddress.equals(config.serverAddress()) &&
			modelId.equals(config.modelId()) &&
			dimension == config.dimension();
	}

	public Path specFile() {
		return specFile;
	}

	public Path databaseDirectory() {
		return databaseDirectory;
	}

	public String serverAddress() {
		return serverAddress;
	}

	public String modelId() {
		return modelId;
	}

	public int dimension() {
		return dimension;
	}

	private static Path normalized(Path path) {
		return path.toAbsolutePath().normalize();
	}
}
