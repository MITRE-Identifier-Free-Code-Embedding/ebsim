package ghidra.features.bsim.embedding.identity;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

class InputRuleTest {

	/** The 29 code points for which Python's {@code str.isspace()} is true. */
	private static final int[] PYTHON_SPACE = { 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1C, 0x1D, 0x1E,
		0x1F, 0x20, 0x85, 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
		0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000 };

	/** A supplementary code point (MATHEMATICAL BOLD CAPITAL A), stored as a surrogate pair. */
	private static final String SUPPLEMENTARY = Character.toString(0x1D400);

	@Test
	void exactlyThe29PythonSpacesAreTrimmed() {
		assertEquals(29, PYTHON_SPACE.length);
		Set<Integer> expected = Arrays.stream(PYTHON_SPACE).boxed().collect(Collectors.toSet());
		for (int cp = 0; cp <= 0x10FFFF; cp++) {
			assertEquals(expected.contains(cp), InputRule.isTrimmedSpace(cp),
				Integer.toHexString(cp));
		}
		for (int cp : PYTHON_SPACE) {
			String s = new String(Character.toChars(cp));
			assertEquals("x", InputRule.trim(s + "x" + s), Integer.toHexString(cp));
		}
	}

	@Test
	void javaTrimNonEquivalentsFollowPython() {
		// String.trim() would strip these control characters; Python keeps them.
		assertEquals("\u0000x\u0008", InputRule.trim("\u0000x\u0008"));
		assertEquals("\u000Ex\u001B", InputRule.trim("\u000Ex\u001B"));
		// String.strip() keeps U+0085, U+00A0, U+2007 and U+202F; Python strips them.
		assertEquals("x", InputRule.trim("\u0085\u00A0\u2007\u202Fx\u3000"));
	}

	@Test
	void innerWhitespaceAndSupplementaryCharactersAreKept() {
		assertEquals("a \n\t b", InputRule.trim("\n a \n\t b \n\n"));
		assertEquals(SUPPLEMENTARY, InputRule.trim(" " + SUPPLEMENTARY + " "));
		assertEquals(SUPPLEMENTARY + "x" + SUPPLEMENTARY,
			InputRule.trim("\u3000" + SUPPLEMENTARY + "x" + SUPPLEMENTARY + "\u2029"));
		// U+200B ZERO WIDTH SPACE is not isspace() in Python, so it stays.
		assertEquals("\u200Bx\u200B", InputRule.trim("\u200Bx\u200B"));
	}

	@Test
	void unchangedTextIsReturnedAsIs() {
		String text = "int f(void) { return 0; }";
		assertEquals(text, InputRule.trim(text));
	}

	@Test
	void unpairedSurrogatesAtTheEndsAreKept() {
		// A lone surrogate is not a space, so trimming stops at it, as in Python.
		assertEquals("\uD835", InputRule.trim(" \uD835"));
		assertEquals("\uD835", InputRule.trim("\uD835\u3000"));
		assertEquals("\uDC00", InputRule.trim("\uDC00 "));
		assertEquals("\uDC00", InputRule.trim("\u2029\uDC00"));
		assertEquals("\uDC00x\uD835", InputRule.trim("\n\uDC00x\uD835\t"));
	}

	@Test
	void emptyAndAllSpaceBecomeEmpty() {
		assertEquals("", InputRule.trim(""));
		assertEquals("", InputRule.trim(" \n\u3000\t"));
		assertEquals("", InputRule.trim(null));
	}

	@Test
	void labelRoundTrips() {
		assertEquals("trim-v1, max 32767 tokens", InputRule.DEFAULT.label());
		assertEquals(InputRule.DEFAULT, InputRule.parse("trim-v1, max 32767 tokens"));
		assertEquals(8192, InputRule.parse("trim-v1, max 8192 tokens").maxTokens());
		assertThrows(IllegalArgumentException.class,
			() -> InputRule.parse("trim-v2, max 1 tokens"));
		assertThrows(IllegalArgumentException.class, () -> InputRule.parse("trim-v1"));
		assertThrows(IllegalArgumentException.class,
			() -> InputRule.parse("trim-v1, max 0 tokens"));
	}

	@Test
	void parseAcceptsTheLargestIntCapAndRefusesOneMore() {
		InputRule largest = InputRule.parse("trim-v1, max 2147483647 tokens");
		assertEquals(Integer.MAX_VALUE, largest.maxTokens());
		assertEquals("trim-v1, max 2147483647 tokens", largest.label());
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
			() -> InputRule.parse("trim-v1, max 2147483648 tokens"));
		assertTrue(e.getMessage().startsWith("Token cap too large"), e.getMessage());
	}

	@Test
	void parseRejectsAnythingLabelCannotProduce() {
		for (String bad : new String[] { null, "", " trim-v1, max 1 tokens",
			"trim-v1, max 1 tokens ", "trim-v1, max -1 tokens", "trim-v1, max 08192 tokens",
			"trim-v1, max 99999999999 tokens", "trim-v1, max 2147483648 tokens",
			"trim-v1, max 9999999999 tokens", "trim-v1,  max 1 tokens",
			"TRIM-V1, max 1 tokens" }) {
			assertThrows(IllegalArgumentException.class, () -> InputRule.parse(bad),
				String.valueOf(bad));
		}
	}

	@Test
	void constructorRejectsUnknownRuleAndNonPositiveCap() {
		assertThrows(IllegalArgumentException.class, () -> new InputRule("trim-v2", 1));
		assertThrows(IllegalArgumentException.class, () -> new InputRule(null, 1));
		assertThrows(IllegalArgumentException.class, () -> new InputRule(InputRule.TRIM_V1, 0));
		assertThrows(IllegalArgumentException.class,
			() -> new InputRule(InputRule.TRIM_V1, -5));
	}

	@Test
	void withMaxTokensKeepsTheTrimRule() {
		InputRule rule = InputRule.DEFAULT.withMaxTokens(8192);
		assertEquals(InputRule.TRIM_V1, rule.trimRule());
		assertEquals(8192, rule.maxTokens());
		assertEquals("trim-v1, max 8192 tokens", rule.label());
		assertEquals(rule, InputRule.parse(rule.label()));
		assertEquals(32767, InputRule.DEFAULT.maxTokens());
		assertThrows(IllegalArgumentException.class, () -> InputRule.DEFAULT.withMaxTokens(0));
	}

	@Test
	void trimInputAppliesThisRulesTrimOnly() {
		assertEquals("x", InputRule.DEFAULT.trimInput("\u3000 x\n\u0085"));
		assertEquals("", InputRule.DEFAULT.trimInput("\u00a0\u2029"));
		// The token cap is not a text operation; trimInput never shortens the text itself.
		assertEquals("abc", InputRule.DEFAULT.withMaxTokens(1).trimInput(" abc "));
	}
}
