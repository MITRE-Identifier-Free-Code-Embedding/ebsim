package ghidra.features.bsim.embedding.core;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


public final class FunctionCodeMetrics {
	private FunctionCodeMetrics() {
	}

	public static int tokenCount(BsimLikeFunction function) {
		return countCodeTokens(function.displayBody());
	}

	public static int countCodeTokens(String code) {
		int count = 0;
		int index = 0;
		while (index < code.length()) {
			char c = code.charAt(index);
			if (Character.isWhitespace(c)) {
				index++;
				continue;
			}
			if (startsWith(code, index, "//")) {
				index = scanLineComment(code, index + 2);
				continue;
			}
			if (startsWith(code, index, "/*")) {
				index = scanBlockComment(code, index + 2);
				continue;
			}
			if (c == '"' || c == '\'') {
				index = scanQuoted(code, index);
				count++;
				continue;
			}
			if (Character.isJavaIdentifierStart(c)) {
				index++;
				while (index < code.length() && Character.isJavaIdentifierPart(code.charAt(index))) {
					index++;
				}
				count++;
				continue;
			}
			if (Character.isDigit(c)) {
				index++;
				while (index < code.length()) {
					char next = code.charAt(index);
					if (!Character.isLetterOrDigit(next) && next != '_' && next != '.') {
						break;
					}
					index++;
				}
				count++;
				continue;
			}
			String operator = scanOperator(code, index);
			if (operator != null) {
				index += operator.length();
				count++;
				continue;
			}
			index++;
		}
		return count;
	}

	private static boolean startsWith(String text, int index, String pattern) {
		return index + pattern.length() <= text.length() &&
			text.regionMatches(index, pattern, 0, pattern.length());
	}

	private static int scanLineComment(String text, int index) {
		while (index < text.length() && text.charAt(index) != '\n') {
			index++;
		}
		return index;
	}

	private static int scanBlockComment(String text, int index) {
		while (index < text.length() && !startsWith(text, index, "*/")) {
			index++;
		}
		return Math.min(text.length(), index + 2);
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

	private static String scanOperator(String text, int index) {
		String[] operators = {
			"<<=", ">>=", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "->", "+=", "-=",
			"*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "::"
		};
		for (String operator : operators) {
			if (startsWith(text, index, operator)) {
				return operator;
			}
		}
		char c = text.charAt(index);
		return "+-*/%=&|!<>?:^~.".indexOf(c) >= 0 ? Character.toString(c) : null;
	}
}
