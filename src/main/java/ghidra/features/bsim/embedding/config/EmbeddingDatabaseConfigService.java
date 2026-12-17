package ghidra.features.bsim.embedding.config;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver;
import ghidra.features.bsim.embedding.engine.EngineDefaults;
import ghidra.features.bsim.embedding.engine.EngineEndpoint;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.IOException;
import java.nio.file.Path;

public final class EmbeddingDatabaseConfigService {
	private EmbeddingDatabaseConfigService() {
	}

	public static EmbeddingDatabaseConfig configure(Path directory, String serverAddress,
			String modelId, Integer dimension) throws IOException, InterruptedException {
		return configure(directory, serverAddress, modelId, dimension, IdentityConsent.DENY);
	}

	/**
	 * Configures the database at {@code directory} for a server, discovering the model and
	 * dimension when not given, after the server's fingerprint check
	 * ({@link IdentityGuard#atConfigure}): a refused or unconfirmed configure creates nothing.
	 *
	 * @param consent asked when a new database would hold a custom model
	 * @throws IdentityRefusedException if the server's model is refused for a new database
	 */
	public static EmbeddingDatabaseConfig configure(Path directory, String serverAddress,
			String modelId, Integer dimension, IdentityConsent consent)
			throws IOException, InterruptedException {
		if (serverAddress == null || serverAddress.isBlank()) {
			throw new IllegalArgumentException("--server is required for configure-db");
		}
		String requestedModel = modelId == null ? "" : modelId.trim();
		int requestedDimension = dimension == null ? -1 : dimension;
		if (requestedModel.isBlank() || requestedDimension < 1) {
			EmbeddingServerMetadata metadata = ModelServerEmbeddingProvider.discover(serverAddress,
				requestedModel, ServerAuth.forServer(
					ModelServerEmbeddingProvider.normalizeModelsUri(serverAddress)));
			if (requestedModel.isBlank()) {
				requestedModel = metadata.modelId();
			}
			if (requestedDimension < 1) {
				requestedDimension = metadata.dimension();
			}
			serverAddress = metadata.serverAddress();
		}
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(directory, serverAddress, requestedModel, requestedDimension);
		IdentityGuard.atConfigure(config, ModelServerEmbeddingProvider.fromConfig(config), consent);
		return config;
	}

	/** Verifies the built-in model and saves its symbolic address through the identity guard. */
	public static EmbeddingDatabaseConfig configureBuiltin(Path directory, BuiltinAddress address,
			IdentityConsent consent) throws IOException, InterruptedException {
		return configureBuiltin(directory, BuiltinEngineResolver.resolve(address, false), consent);
	}

	/** Configures a database with the engine's current settings and actual artifact selection. */
	public static EmbeddingDatabaseConfig configureBuiltin(Path directory, IdentityConsent consent)
			throws IOException, InterruptedException {
		return configureBuiltin(directory, BuiltinEngineResolver.resolveDefault(), consent);
	}

	/** Saves the actual quant and context of an already resolved engine, including a fallback. */
	public static EmbeddingDatabaseConfig configureBuiltin(Path directory, EngineEndpoint endpoint,
			IdentityConsent consent) throws IOException, InterruptedException {
		BuiltinAddress address = endpoint.config().address();
		String server = endpoint.baseUri().toString();
		ServerAuth auth = BuiltinEngineResolver.authFor(endpoint);
		String alias = EngineDefaults.MODEL_ALIAS;
		EmbeddingServerMetadata metadata = ModelServerEmbeddingProvider.discover(server, alias, auth);
		var config = new EmbeddingDatabaseConfig(directory, address.format(), alias, metadata.dimension());
		var provider = ModelServerEmbeddingProvider.forBuiltin(address, endpoint, config.dimension());
		IdentityGuard.atConfigure(config, provider, consent);
		return config;
	}

	/** Prepares a GUI configuration for the tested generation without creating the database. */
	public static IdentityGuard.PreparedConfiguration prepareBuiltin(Path directory,
			BuiltinEngineResolver.VerifiedEngine verified) throws IOException {
		EngineEndpoint endpoint = verified.endpoint();
		BuiltinAddress address = endpoint.config().address();
		int dimension = verified.manifest().dimension();
		var metadata = new EmbeddingServerMetadata(address.format(), EngineDefaults.MODEL_ALIAS,
			dimension);
		var config = new EmbeddingDatabaseConfig(directory, metadata.serverAddress(), metadata.modelId(),
			metadata.dimension());
		var provider = ModelServerEmbeddingProvider.forBuiltin(address, endpoint, dimension);
		return IdentityGuard.prepareConfigure(config, provider, verified.manifest(),
			verified.fingerprint(), IdentityConsent.DENY);
	}

	public static EmbeddingDatabaseConfig open(Path directory, String serverAddress, String modelId,
			Integer dimension) throws IOException {
		EmbeddingDatabaseMetadata metadata = readMetadata(directory);
		String effectiveServer = blankToDefault(serverAddress, metadata.serverAddress());
		String effectiveModel = blankToDefault(modelId, metadata.modelId());
		int effectiveDimension = dimension == null || dimension < 1 ? metadata.dimension() : dimension;
		return new EmbeddingDatabaseConfig(directory, effectiveServer, effectiveModel,
			effectiveDimension);
	}

	public static EmbeddingDatabaseMetadata readMetadata(Path directory) throws IOException {
		if (!LocalEmbeddingBsimStore.isStore(directory)) {
			throw new IOException("Embedding database is not configured: " + directory);
		}
		return LocalEmbeddingBsimStore.readMetadata(directory);
	}

	private static String blankToDefault(String value, String defaultValue) {
		return value == null || value.isBlank() ? defaultValue : value.trim();
	}
}
