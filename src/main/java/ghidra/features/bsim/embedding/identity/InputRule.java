package ghidra.features.bsim.embedding.identity;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * How EBSim prepares each input for the model server, recorded with every database: the trim rule
 * and the token cap. {@link #DEFAULT} is the rule the published model was trained with.
 *
 * <p>
 * {@code trim-v1} is Python's {@code str.strip()}: it removes, at both ends, every code point for
 * which Python's {@code str.isspace()} is true (29 of them, see {@link #isTrimmedSpace(int)}).
 * Java's {@link String#trim()} and {@link String#strip()} are both different and must not be used.
 *
 * @param trimRule the trim rule id; only {@link #TRIM_V1} exists
 * @param maxTokens the largest number of tokens one input may have, at least 1
 */
public record InputRule(String trimRule, int maxTokens) {

	public static final String TRIM_V1 = "trim-v1";

	/** The server context (32768) minus one, so the end-of-text token is kept. */
	public static final int DEFAULT_MAX_TOKENS = 32767;

	public static final InputRule DEFAULT = new InputRule(TRIM_V1, DEFAULT_MAX_TOKENS);

	/** Exactly the text {@link #label()} produces; the count has no sign and no leading zero. */
	private static final Pattern LABEL =
		Pattern.compile(Pattern.quote(TRIM_V1) + ", max ([1-9][0-9]{0,9}) tokens");

	public InputRule {
		if (!TRIM_V1.equals(trimRule)) {
			throw new IllegalArgumentException("Unknown trim rule: " + trimRule);
		}
		if (maxTokens < 1) {
			throw new IllegalArgumentException("Token cap must be at least 1: " + maxTokens);
		}
	}

	/**
	 * Applies {@code trim-v1}: removes every {@link #isTrimmedSpace(int) trimmed space} at both
	 * ends of {@code text}, walking code points so surrogate pairs are never split.
	 *
	 * @param text the input, may be null
	 * @return the trimmed text; {@code ""} for null, empty or all-space input
	 */
	public static String trim(String text) {
		if (text == null) {
			return "";
		}
		int start = 0;
		int end = text.length();
		while (start < end) {
			int cp = text.codePointAt(start);
			if (!isTrimmedSpace(cp)) {
				break;
			}
			start += Character.charCount(cp);
		}
		while (end > start) {
			int cp = text.codePointBefore(end);
			if (!isTrimmedSpace(cp)) {
				break;
			}
			end -= Character.charCount(cp);
		}
		return text.substring(start, end);
	}

	/**
	 * Applies this rule's trim to {@code text}. The token cap is not applied here: counting
	 * tokens needs the server's tokenizer.
	 *
	 * @param text the input, may be null
	 * @return the trimmed text; {@code ""} for null, empty or all-space input
	 */
	public String trimInput(String text) {
		// trim-v1 is the only trim rule the constructor accepts.
		return trim(text);
	}

	/**
	 * Whether Python's {@code str.isspace()} is true for {@code codePoint}: U+0009 to U+000D,
	 * U+001C to U+0020, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F
	 * and U+3000. The set is listed explicitly rather than derived from
	 * {@link Character#isWhitespace(int)}, so {@code trim-v1} stays the same on every JDK whatever
	 * its Unicode tables say.
	 *
	 * @param codePoint any code point
	 * @return true if {@code trim-v1} removes it at either end
	 */
	public static boolean isTrimmedSpace(int codePoint) {
		return switch (codePoint) {
			case 0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x001C, 0x001D, 0x001E, 0x001F, 0x0020,
					0x0085, 0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005,
					0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F,
					0x3000 -> true;
			default -> false;
		};
	}

	/**
	 * The recorded form of this rule, for example {@code "trim-v1, max 32767 tokens"}.
	 *
	 * @return the label {@link #parse(String)} reads back
	 */
	public String label() {
		return trimRule + ", max " + maxTokens + " tokens";
	}

	/**
	 * Reads a label written by {@link #label()}.
	 *
	 * @param label the recorded label
	 * @return the rule it names
	 * @throws IllegalArgumentException if {@code label} is not exactly a {@code trim-v1} label with
	 *             a positive token cap
	 */
	public static InputRule parse(String label) {
		Matcher m = label == null ? null : LABEL.matcher(label);
		if (m == null || !m.matches()) {
			throw new IllegalArgumentException("Not an input rule label: " + label);
		}
		long maxTokens = Long.parseLong(m.group(1));
		if (maxTokens > Integer.MAX_VALUE) {
			throw new IllegalArgumentException("Token cap too large: " + label);
		}
		return new InputRule(TRIM_V1, (int) maxTokens);
	}

	/**
	 * This rule with another token cap.
	 *
	 * @param newMaxTokens the new cap, at least 1
	 * @return a rule with the same trim rule and {@code newMaxTokens}
	 */
	public InputRule withMaxTokens(int newMaxTokens) {
		return new InputRule(trimRule, newMaxTokens);
	}
}
