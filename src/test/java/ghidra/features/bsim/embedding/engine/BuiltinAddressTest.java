package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class BuiltinAddressTest {
	@Test
	void formatsAndParses() {
		BuiltinAddress address = new BuiltinAddress("Q8_0", 32768);
		assertEquals("ebsim-builtin:Q8_0/c32768", address.format());
		assertEquals(address, BuiltinAddress.parse(address.format()));
		assertEquals(new BuiltinAddress("F16", 8192), BuiltinAddress.parse("ebsim-builtin:F16/c8192"));
	}

	@Test
	void refusesUnknownQuantOrContext() {
		for (String suffix : new String[] {"F32/c32768", "F16/c2048", "F16/c+8192",
				"F16/c08192", "F16/c8192/extra", "F16/c8192?port=123", "F16/c999999999999"}) {
			assertThrows(IllegalArgumentException.class, () -> BuiltinAddress.parse(BuiltinAddress.PREFIX + suffix));
		}
		assertThrows(IllegalArgumentException.class, () -> new BuiltinAddress(null, 8192));
		assertThrows(IllegalArgumentException.class, () -> new BuiltinAddress("F16", 0));
	}

	@Test
	void httpAddressesAreNotBuiltin() {
		assertTrue(BuiltinAddress.isBuiltin("ebsim-builtin:Q8_0/c32768"));
		assertFalse(BuiltinAddress.isBuiltin("https://example.org/v1/models"));
		assertFalse(BuiltinAddress.isBuiltin(null));
	}

	@Test
	void maxTokensIsContextMinusOne() {
		assertEquals(32767, new BuiltinAddress("Q8_0", 32768).maxTokens());
		assertEquals(8191, new BuiltinAddress("F16", 8192).maxTokens());
	}
}
