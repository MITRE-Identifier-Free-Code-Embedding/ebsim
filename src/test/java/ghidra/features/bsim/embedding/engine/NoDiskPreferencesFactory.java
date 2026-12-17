package ghidra.features.bsim.embedding.engine;

import java.util.prefs.Preferences;
import java.util.prefs.PreferencesFactory;

/** Makes any access to a JVM preferences root a test failure before it reaches the host. */
public final class NoDiskPreferencesFactory implements PreferencesFactory {
	@Override
	public Preferences userRoot() {
		throw new AssertionError("Test attempted to access the Java user preferences root.");
	}

	@Override
	public Preferences systemRoot() {
		throw new AssertionError("Test attempted to access the Java system preferences root.");
	}
}
