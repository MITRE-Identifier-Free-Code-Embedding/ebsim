package ghidra.features.bsim.embedding.identity;

import java.io.FileNotFoundException;

import ghidra.framework.Application;

/** Looks up the fingerprint in an initialized Ghidra extension. */
final class FingerprintModuleData {
	private FingerprintModuleData() {}

	static FingerprintManifest.ModuleResource find() throws FileNotFoundException {
		var resource = Application.getModuleDataFile(FingerprintManifest.MODULE,
			FingerprintManifest.MODULE_DATA_PATH);
		return new FingerprintManifest.ModuleResource("data/" + FingerprintManifest.MODULE_DATA_PATH,
			resource::getInputStream);
	}
}
