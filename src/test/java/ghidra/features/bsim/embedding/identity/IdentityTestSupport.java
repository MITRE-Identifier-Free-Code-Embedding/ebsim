package ghidra.features.bsim.embedding.identity;

import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.util.Iterator;
import java.util.List;

import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;

/**
 * Identity state and stand-in programs for tests outside this package: a missing shipped
 * manifest, a clean session cache, and programs that only list their functions.
 */
public final class IdentityTestSupport {

	/** The executable MD5 of {@link #program}. */
	public static final String MD5 = "0123456789abcdef0123456789abcdef";

	private IdentityTestSupport() {
	}

	/** Points the shipped manifest at a file that does not exist and forgets every check. */
	public static void missingManifest(Path dir) {
		useManifest(dir.resolve("absent-manifest.json"));
	}

	/** Uses a test manifest and forgets any state from another manifest. */
	public static void useManifest(Path path) {
		System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, path.toString());
		forgetChecks();
	}

	/** Writes and installs a synthetic manifest with the shipped number of probes. */
	public static void useSyntheticManifest(Path dir, int dimension) {
		useManifest(SyntheticManifest.write(dir,
			SyntheticManifest.json(1, FingerprintManifest.PUBLISHED_PROBE_COUNT, dimension, 0.999)));
	}

	/** Restores the default manifest lookup and forgets every check. */
	public static void reset() {
		System.clearProperty(FingerprintManifest.MANIFEST_PROPERTY);
		forgetChecks();
	}

	private static void forgetChecks() {
		FingerprintManifest.resetShippedForTests();
		FingerprintChecker.clearCacheForTests();
		IdentityGuard.clearSearchFailuresForTests();
	}

	/** A program that lists {@code functions}, named sample.exe, with {@link #MD5}. */
	public static Program program(List<Function> functions) {
		CompilerSpec compiler = proxy(CompilerSpec.class, (method, args) ->
			method.equals("getCompilerSpecID") ? new CompilerSpecID("gcc") : null);
		FunctionManager manager = proxy(FunctionManager.class, (method, args) -> switch (method) {
			case "getFunctionsNoStubs", "getFunctions" -> iterator(functions.iterator());
			case "getFunctionCount" -> functions.size();
			default -> null;
		});
		return proxy(Program.class, (method, args) -> switch (method) {
			case "getFunctionManager" -> manager;
			case "getCompilerSpec" -> compiler;
			case "getExecutableMD5" -> MD5;
			case "getName" -> "sample.exe";
			default -> null;
		});
	}

	/** A function with a default name and no symbol. */
	public static Function function(String name) {
		var address = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0).getAddress(0x1000);
		return proxy(Function.class, (method, args) -> switch (method) {
			case "getName" -> name;
			case "getEntryPoint" -> address;
			case "getPrototypeString" -> "int " + name + "(int x)";
			default -> null;
		});
	}

	private static FunctionIterator iterator(Iterator<Function> functions) {
		return proxy(FunctionIterator.class, (method, args) -> switch (method) {
			case "hasNext" -> functions.hasNext();
			case "next" -> functions.next();
			default -> null;
		});
	}

	private interface Answer {
		Object answer(String method, Object[] args);
	}

	private static <T> T proxy(Class<T> type, Answer answer) {
		Object proxy = Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type },
			(self, method, args) -> switch (method.getName()) {
				case "equals" -> self == args[0];
				case "hashCode" -> System.identityHashCode(self);
				case "toString" -> type.getSimpleName() + " stand-in";
				case "iterator" -> self;
				default -> {
					Object value = answer.answer(method.getName(), args);
					yield value != null ? value : defaultValue(method.getReturnType());
				}
			});
		return type.cast(proxy);
	}

	private static Object defaultValue(Class<?> type) {
		if (type == boolean.class) {
			return false;
		}
		if (type == int.class) {
			return 0;
		}
		if (type == long.class) {
			return 0L;
		}
		return null;
	}
}
