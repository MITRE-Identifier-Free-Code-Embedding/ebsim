package ghidra.features.bsim.embedding.ui;

import java.net.URI;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import java.util.function.Function;

import ghidra.features.bsim.embedding.model.EmbeddingServerMetadata;
import ghidra.features.bsim.embedding.model.ServerAuth.AuthSettings;

/**
 * Remembers the last successful Test server result in Configure Database, so OK can reuse it
 * instead of checking the same server again. A result is reused only while the address, the
 * API key settings and the chosen model still match what was tested. Use it on the Swing thread
 * only.
 */
public final class TestedServer<T> {

	private final Function<T, EmbeddingServerMetadata> metadata;

	private String address;
	private AuthSettings auth;
	private T result;
	private BooleanSupplier current = () -> true;

	public TestedServer(Function<T, EmbeddingServerMetadata> metadata) {
		this.metadata = metadata;
	}

	/** Records a successful check of {@code address} made with these key settings. */
	public void remember(String address, AuthSettings auth, T result) {
		current = () -> true;
		this.address = address.trim();
		this.auth = auth;
		this.result = result;
	}

	/** Records a checked snapshot only while its origin action token is still current. */
	public boolean remember(String address, ServerConnectionPanel.Snapshot snapshot, T result) {
		if (!snapshot.isCurrent()) {
			forget();
			return false;
		}
		URI server = URI.create(metadata.apply(result).serverAddress());
		remember(address, snapshot.pendingSettings(server), result);
		current = snapshot::isCurrent;
		return true;
	}

	/** Drops the recorded result, for example when the address field changes. */
	public void forget() {
		address = null;
		auth = null;
		result = null;
		current = () -> true;
	}

	/**
	 * The result from a successful check of exactly this address with these key settings, or
	 * null. A blank {@code requestedModel} accepts the tested model; any other must name it.
	 */
	public T resultFor(String address, String requestedModel,
			AuthSettings auth) {
		if (!current.getAsBoolean()) {
			forget();
			return null;
		}
		if (this.address == null || !this.address.equals(address.trim()) ||
			!Objects.equals(this.auth, auth)) {
			return null;
		}
		String model = requestedModel == null ? "" : requestedModel.trim();
		return model.isEmpty() || model.equals(metadata.apply(result).modelId()) ? result : null;
	}
}
