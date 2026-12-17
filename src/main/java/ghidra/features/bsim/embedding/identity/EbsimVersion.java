package ghidra.features.bsim.embedding.identity;

/** The EBSim release version, as recorded with each identity verification. */
public final class EbsimVersion {

	/** The version reported when the classes do not come from a built extension jar. */
	static final String DEV = "dev";

	private EbsimVersion() {
	}

	/**
	 * The {@code Implementation-Version} the build writes into the extension jar's manifest (the
	 * {@code pluginVersion} of {@code extension.properties}).
	 *
	 * @return that version, or {@code "dev"} when the classes were not loaded from that jar
	 */
	public static String current() {
		Package pkg = EbsimVersion.class.getPackage();
		String version = pkg == null ? null : pkg.getImplementationVersion();
		return version == null || version.isBlank() ? DEV : version;
	}
}
