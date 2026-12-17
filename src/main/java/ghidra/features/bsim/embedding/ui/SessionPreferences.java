package ghidra.features.bsim.embedding.ui;

import java.util.HashMap;
import java.util.Map;
import java.util.prefs.AbstractPreferences;

/** In-memory GUI preferences for an isolated engine check. */
public final class SessionPreferences extends AbstractPreferences {
	private final Map<String, String> values = new HashMap<>();
	private final Map<String, SessionPreferences> children = new HashMap<>();

	public SessionPreferences() {
		this(null, "");
	}

	private SessionPreferences(SessionPreferences parent, String name) {
		super(parent, name);
	}

	@Override
	protected void putSpi(String key, String value) {
		values.put(key, value);
	}

	@Override
	protected String getSpi(String key) {
		return values.get(key);
	}

	@Override
	protected void removeSpi(String key) {
		values.remove(key);
	}

	@Override
	protected void removeNodeSpi() {
		((SessionPreferences) parent()).forgetChild(name());
	}

	private synchronized void forgetChild(String name) {
		children.remove(name);
	}

	@Override
	protected String[] keysSpi() {
		return values.keySet().toArray(String[]::new);
	}

	@Override
	protected String[] childrenNamesSpi() {
		return children.keySet().toArray(String[]::new);
	}

	@Override
	protected AbstractPreferences childSpi(String name) {
		return children.computeIfAbsent(name, key -> new SessionPreferences(this, key));
	}

	@Override
	protected void syncSpi() {
	}

	@Override
	protected void flushSpi() {
	}
}
