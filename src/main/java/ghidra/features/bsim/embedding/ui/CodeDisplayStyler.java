package ghidra.features.bsim.embedding.ui;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.util.*;


import java.awt.Color;
import java.awt.Font;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultStyledDocument;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

public final class CodeDisplayStyler {
	private static final Set<String> C_KEYWORDS = Set.of("auto", "bool", "break", "case",
		"char", "class", "const", "constexpr", "consteval", "continue", "decltype", "default",
		"delete", "do", "double", "else", "enum", "explicit", "extern", "false", "float",
		"for", "friend", "goto", "if", "inline", "int", "long", "namespace", "new", "noexcept",
		"NULL", "null", "operator", "private", "protected", "public", "return", "short",
		"signed", "sizeof", "static", "struct", "switch", "template", "this", "true",
		"typedef", "typename", "union", "unsigned", "using", "virtual", "void", "volatile",
		"while");
	private static final SimpleAttributeSet CODE_STYLE =
		attributes(Font.MONOSPACED, 12, new Color(31, 35, 40), false, false);
	private static final SimpleAttributeSet KEYWORD_STYLE =
		attributes(Font.MONOSPACED, 12, new Color(9, 86, 180), true, false);
	private static final SimpleAttributeSet NUMBER_STYLE =
		attributes(Font.MONOSPACED, 12, new Color(130, 80, 223), false, false);
	private static final SimpleAttributeSet STRING_STYLE =
		attributes(Font.MONOSPACED, 12, new Color(17, 109, 66), false, false);
	private static final SimpleAttributeSet COMMENT_STYLE =
		attributes(Font.MONOSPACED, 12, new Color(96, 108, 118), false, true);
	private static final SimpleAttributeSet OPERATOR_STYLE =
		attributes(Font.MONOSPACED, 12, new Color(105, 45, 145), false, false);
	private static final Color[] SIMILAR_REGION_COLORS = {
		new Color(255, 253, 232),
		new Color(243, 250, 244),
		new Color(244, 248, 255),
		new Color(252, 247, 255),
		new Color(255, 248, 241)
	};
	private static final SimpleAttributeSet[] SIMILAR_REGION_STYLES =
		Arrays.stream(SIMILAR_REGION_COLORS)
				.map(CodeDisplayStyler::highlightAttributes)
				.toArray(SimpleAttributeSet[]::new);

	private CodeDisplayStyler() {
	}

	public static DefaultStyledDocument codeDocument(String code) throws BadLocationException {
		DefaultStyledDocument document = new DefaultStyledDocument();
		appendHighlightedCode(document, code);
		return document;
	}

	public static void appendHighlightedCode(StyledDocument document, String code)
			throws BadLocationException {
		int index = 0;
		while (index < code.length()) {
			char c = code.charAt(index);
			if (startsWith(code, index, "//")) {
				int end = index + 2;
				while (end < code.length() && code.charAt(end) != '\n') {
					end++;
				}
				append(document, code.substring(index, end), COMMENT_STYLE);
				index = end;
				continue;
			}
			if (startsWith(code, index, "/*")) {
				int end = index + 2;
				while (end < code.length() && !startsWith(code, end, "*/")) {
					end++;
				}
				end = Math.min(code.length(), end + 2);
				append(document, code.substring(index, end), COMMENT_STYLE);
				index = end;
				continue;
			}
			if (c == '"' || c == '\'') {
				int end = scanQuoted(code, index);
				append(document, code.substring(index, end), STRING_STYLE);
				index = end;
				continue;
			}
			if (Character.isJavaIdentifierStart(c)) {
				int end = index + 1;
				while (end < code.length() && Character.isJavaIdentifierPart(code.charAt(end))) {
					end++;
				}
				String token = code.substring(index, end);
				append(document, token, C_KEYWORDS.contains(token) ? KEYWORD_STYLE : CODE_STYLE);
				index = end;
				continue;
			}
			if (Character.isDigit(c)) {
				int end = index + 1;
				while (end < code.length()) {
					char next = code.charAt(end);
					if (!Character.isLetterOrDigit(next) && next != '_' && next != '.') {
						break;
					}
					end++;
				}
				append(document, code.substring(index, end), NUMBER_STYLE);
				index = end;
				continue;
			}
			append(document, Character.toString(c), isOperator(c) ? OPERATOR_STYLE : CODE_STYLE);
			index++;
		}
	}

	/** A matched pair together with the background color both of its sides are painted with. */
	public record HighlightedRegion(SimilarRegionMatcher.SimilarRegion pair, Color color) {
	}

	/**
	 * Highlights the high-confidence similar regions of both panes and returns them, each with its
	 * color, sorted top to bottom by query-pane start. This is the one place that orders regions:
	 * the palette cycles in this order and navigation follows it.
	 */
	public static List<HighlightedRegion> applySimilarRegionHighlights(
			StyledDocument leftDocument, int leftOffset, String leftCode,
			StyledDocument rightDocument, int rightOffset, String rightCode) {
		List<SimilarRegionMatcher.SimilarRegion> regions =
			SimilarRegionMatcher.findHighConfidenceRegions(leftCode, rightCode)
					.stream()
					.sorted(Comparator.comparingInt(
						(SimilarRegionMatcher.SimilarRegion region) -> region.left().start()))
					.toList();
		List<HighlightedRegion> highlighted = new ArrayList<>(regions.size());
		for (int index = 0; index < regions.size(); index++) {
			SimpleAttributeSet style = SIMILAR_REGION_STYLES[index % SIMILAR_REGION_STYLES.length];
			SimilarRegionMatcher.SimilarRegion region = regions.get(index);
			applyHighlight(leftDocument, leftOffset, region.left(), style);
			applyHighlight(rightDocument, rightOffset, region.right(), style);
			highlighted.add(new HighlightedRegion(region, similarRegionColor(index)));
		}
		return List.copyOf(highlighted);
	}

	/** Background color of the region at {@code sortedIndex} in top-to-bottom order. */
	static Color similarRegionColor(int sortedIndex) {
		return SIMILAR_REGION_COLORS[sortedIndex % SIMILAR_REGION_COLORS.length];
	}

	private static void applyHighlight(StyledDocument document, int offset,
			SimilarRegionMatcher.TextRange range, SimpleAttributeSet style) {
		int start = offset + range.start();
		int length = Math.min(range.length(), document.getLength() - start);
		if (length > 0) {
			document.setCharacterAttributes(start, length, style, false);
		}
	}

	private static void append(StyledDocument document, String text, SimpleAttributeSet style)
			throws BadLocationException {
		document.insertString(document.getLength(), text, style);
	}

	private static boolean startsWith(String text, int index, String pattern) {
		return index + pattern.length() <= text.length() &&
			text.regionMatches(index, pattern, 0, pattern.length());
	}

	private static int scanQuoted(String text, int start) {
		char quote = text.charAt(start);
		boolean escaped = false;
		int index = start + 1;
		while (index < text.length()) {
			char c = text.charAt(index++);
			if (escaped) {
				escaped = false;
			}
			else if (c == '\\') {
				escaped = true;
			}
			else if (c == quote || c == '\n' || c == '\r') {
				break;
			}
		}
		return index;
	}

	private static boolean isOperator(char c) {
		return "{}[]();,.+-*/%=&|!<>?:^~".indexOf(c) >= 0;
	}

	private static SimpleAttributeSet attributes(String family, int size, Color color, boolean bold,
			boolean italic) {
		SimpleAttributeSet attributes = new SimpleAttributeSet();
		StyleConstants.setFontFamily(attributes, family);
		StyleConstants.setFontSize(attributes, size);
		StyleConstants.setForeground(attributes, color);
		StyleConstants.setBold(attributes, bold);
		StyleConstants.setItalic(attributes, italic);
		return attributes;
	}

	private static SimpleAttributeSet highlightAttributes(Color color) {
		SimpleAttributeSet attributes = new SimpleAttributeSet();
		StyleConstants.setBackground(attributes, color);
		return attributes;
	}
}
