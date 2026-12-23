package ghidra.features.bsim.embedding.naming;

import static org.junit.jupiter.api.Assertions.*;

import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.Map;

import org.junit.jupiter.api.Test;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

class ReviewedRenameTargetTest {
	private static final Address ENTRY =
		new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0).getAddress(0x10);
	@Test
	void resolvesOnlyTheUnchangedReviewedFunction() {
		var reviewed = new SourceMatchRename.ReviewedTarget(ENTRY, 7, "original", SourceType.DEFAULT);
		var unchanged = function(7, "original", SourceType.DEFAULT);
		assertSame(unchanged, reviewed.resolve(programWith(unchanged)));
		assertNull(reviewed.resolve(programWith(null)));
		assertNull(reviewed.resolve(programWith(function(8, "original", SourceType.DEFAULT))));
		assertNull(reviewed.resolve(programWith(function(7, "edited", SourceType.DEFAULT))));
		assertNull(reviewed.resolve(programWith(function(7, "original", SourceType.USER_DEFINED))));
	}

	private static Program programWith(Function current) {
		var manager = proxy(FunctionManager.class, Collections.singletonMap("getFunctionAt", current));
		return proxy(Program.class, Map.of("getFunctionManager", manager));
	}

	private static Function function(long id, String name, SourceType source) {
		var symbol = proxy(Symbol.class, Map.of("getID", id, "getSource", source));
		return proxy(Function.class, Map.of("getName", name, "getSymbol", symbol,
			"getFunctionThunkAddresses", new Address[0], "getEntryPoint", ENTRY));
	}

	private static <T> T proxy(Class<T> type, Map<String, ?> answers) {
		return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type },
			(proxy, method, args) -> {
				if (!answers.containsKey(method.getName())) {
					throw new UnsupportedOperationException(method.getName());
				}
				return answers.get(method.getName());
			}));
	}
}
