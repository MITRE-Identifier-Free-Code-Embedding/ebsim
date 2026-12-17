package ghidra.features.bsim.embedding.naming;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class SimilarRegionMatcher {
	private static final int MAX_WINDOW_SEGMENTS = 3;
	private static final int MIN_WINDOW_TOKENS = 8;
	private static final int MAX_WINDOW_TOKENS = 90;
	private static final int MAX_CANDIDATES = 240;
	private static final double HIGH_CONFIDENCE_THRESHOLD = 0.82;
	private static final double MIN_SHARED_WEIGHT = 7.0;
	private static final double MIN_ANCHOR_STRENGTH = 3.0;
	private static final Set<String> KEYWORDS = Set.of("auto", "bool", "break", "case",
		"char", "class", "const", "constexpr", "consteval", "continue", "decltype", "default",
		"delete", "do", "double", "else", "enum", "explicit", "extern", "false", "float",
		"for", "friend", "goto", "if", "inline", "int", "long", "namespace", "new", "noexcept",
		"null", "operator", "private", "protected", "public", "return", "short", "signed",
		"sizeof", "static", "struct", "switch", "template", "this", "true", "typedef",
		"typename", "union", "unsigned", "using", "virtual", "void", "volatile", "while");
	private static final Set<String> STRUCTURAL_KEYWORDS = Set.of("break", "case", "continue",
		"do", "else", "for", "goto", "if", "return", "switch", "while");

	private SimilarRegionMatcher() {
	}

	public static List<SimilarRegion> findHighConfidenceRegions(String leftText, String rightText) {
		List<Segment> leftSegments = splitSegments(leftText);
		List<Segment> rightSegments = splitSegments(rightText);
		if (leftSegments.isEmpty() || rightSegments.isEmpty()) {
			return List.of();
		}

		List<ScoredPair> pairs = new ArrayList<>();
		pairs.addAll(findAnchoredPairs(leftSegments, rightSegments));

		List<Candidate> leftCandidates = createCandidates(leftSegments);
		List<Candidate> rightCandidates = createCandidates(rightSegments);
		if (!leftCandidates.isEmpty() && !rightCandidates.isEmpty()) {
			for (Candidate left : leftCandidates) {
				for (Candidate right : rightCandidates) {
					ScoredPair pair = score(left, right);
					if (pair != null && pair.confidence() >= HIGH_CONFIDENCE_THRESHOLD) {
						pairs.add(pair);
					}
				}
			}
		}
		pairs.sort(Comparator.comparingDouble(ScoredPair::confidence).reversed());

		List<SimilarRegion> regions = new ArrayList<>();
		List<TextRange> usedLeft = new ArrayList<>();
		List<TextRange> usedRight = new ArrayList<>();
		for (ScoredPair pair : pairs) {
			TextRange leftRange = expandToLineBoundaries(leftText, pair.left().range());
			TextRange rightRange = expandToLineBoundaries(rightText, pair.right().range());
			if (overlapsAny(leftRange, usedLeft) || overlapsAny(rightRange, usedRight)) {
				continue;
			}
			usedLeft.add(leftRange);
			usedRight.add(rightRange);
			regions.add(new SimilarRegion(leftRange, rightRange, pair.confidence()));
		}
		return regions;
	}

	private static List<Candidate> createCandidates(String text) {
		return createCandidates(splitSegments(text));
	}

	private static List<Candidate> createCandidates(List<Segment> segments) {
		List<Candidate> candidates = new ArrayList<>();
		for (int start = 0; start < segments.size(); start++) {
			List<Token> windowTokens = new ArrayList<>();
			int windowStart = segments.get(start).range().start();
			int windowEnd = segments.get(start).range().end();
			for (int size = 0; size < MAX_WINDOW_SEGMENTS && start + size < segments.size();
					size++) {
				Segment segment = segments.get(start + size);
				windowTokens.addAll(segment.tokens());
				windowEnd = segment.range().end();
				if (windowTokens.size() > MAX_WINDOW_TOKENS) {
					break;
				}
				if (windowTokens.size() >= MIN_WINDOW_TOKENS) {
					candidates.add(Candidate.create(new TextRange(windowStart, windowEnd),
						List.copyOf(windowTokens)));
				}
			}
		}
		if (candidates.size() <= MAX_CANDIDATES) {
			return candidates;
		}
		candidates.sort(Comparator.comparingDouble(Candidate::informativeness).reversed());
		List<Candidate> trimmed = new ArrayList<>(candidates.subList(0, MAX_CANDIDATES));
		trimmed.sort(Comparator.comparingInt(candidate -> candidate.range().start()));
		return trimmed;
	}

	private static List<ScoredPair> findAnchoredPairs(List<Segment> leftSegments,
			List<Segment> rightSegments) {
		Map<Integer, Set<String>> rightAnchors = new HashMap<>();
		Map<String, List<Integer>> rightByAnchor = new HashMap<>();
		for (int index = 0; index < rightSegments.size(); index++) {
			Set<String> anchors = anchorKeys(rightSegments.get(index));
			if (anchors.isEmpty()) {
				continue;
			}
			rightAnchors.put(index, anchors);
			for (String anchor : anchors) {
				rightByAnchor.computeIfAbsent(anchor, key -> new ArrayList<>()).add(index);
			}
		}

		List<ScoredPair> pairs = new ArrayList<>();
		Set<String> seenPairs = new HashSet<>();
		for (int leftIndex = 0; leftIndex < leftSegments.size(); leftIndex++) {
			Set<String> leftAnchors = anchorKeys(leftSegments.get(leftIndex));
			if (leftAnchors.isEmpty()) {
				continue;
			}
			Map<Integer, Set<String>> sharedByRight = new HashMap<>();
			for (String anchor : leftAnchors) {
				for (int rightIndex : rightByAnchor.getOrDefault(anchor, List.of())) {
					if (rightAnchors.get(rightIndex).contains(anchor)) {
						sharedByRight.computeIfAbsent(rightIndex, key -> new HashSet<>())
								.add(anchor);
					}
				}
			}
			for (Map.Entry<Integer, Set<String>> entry : sharedByRight.entrySet()) {
				int rightIndex = entry.getKey();
				String pairKey = leftIndex + ":" + rightIndex;
				if (!seenPairs.add(pairKey)) {
					continue;
				}
				Candidate left = Candidate.create(leftSegments.get(leftIndex).range(),
					leftSegments.get(leftIndex).tokens());
				Candidate right = Candidate.create(rightSegments.get(rightIndex).range(),
					rightSegments.get(rightIndex).tokens());
				ScoredPair pair = scoreAnchored(left, right, entry.getValue());
				if (pair != null) {
					pairs.add(pair);
				}
			}
		}
		return pairs;
	}

	private static List<Segment> splitSegments(String text) {
		List<Token> tokens = tokenize(text);
		List<Segment> segments = new ArrayList<>();
		List<Token> segmentTokens = new ArrayList<>();
		int segmentStart = -1;
		for (Token token : tokens) {
			if (segmentStart < 0) {
				segmentStart = token.start();
			}
			segmentTokens.add(token);
			if (token.endsSegment()) {
				addSegment(segments, segmentStart, token.end(), segmentTokens);
				segmentTokens = new ArrayList<>();
				segmentStart = -1;
			}
		}
		if (!segmentTokens.isEmpty()) {
			addSegment(segments, segmentStart, segmentTokens.get(segmentTokens.size() - 1).end(),
				segmentTokens);
		}
		return segments;
	}

	private static void addSegment(List<Segment> segments, int start, int end, List<Token> tokens) {
		if (tokens.stream().anyMatch(token -> token.weight() >= 0.7)) {
			segments.add(new Segment(new TextRange(start, end), List.copyOf(tokens)));
		}
	}

	private static List<Token> tokenize(String text) {
		List<Token> tokens = new ArrayList<>();
		int index = 0;
		while (index < text.length()) {
			char c = text.charAt(index);
			if (Character.isWhitespace(c)) {
				index++;
				continue;
			}
			if (startsWith(text, index, "//")) {
				index = scanLineComment(text, index + 2);
				continue;
			}
			if (startsWith(text, index, "/*")) {
				index = scanBlockComment(text, index + 2);
				continue;
			}
			if (c == '"' || c == '\'') {
				int end = scanQuoted(text, index);
				tokens.add(new Token("literal:" + text.substring(index, end), "LITERAL", 2.0,
					index, end, false));
				index = end;
				continue;
			}
			if (Character.isJavaIdentifierStart(c)) {
				int end = index + 1;
				while (end < text.length() && Character.isJavaIdentifierPart(text.charAt(end))) {
					end++;
				}
				String raw = text.substring(index, end);
				String normalized = raw.toLowerCase(Locale.ROOT);
				if (KEYWORDS.contains(normalized)) {
					boolean structural = STRUCTURAL_KEYWORDS.contains(normalized);
					tokens.add(new Token("kw:" + normalized, "kw:" + normalized,
						structural ? 1.5 : 0.8, index, end, false));
				}
				else {
					boolean call = nextNonWhitespace(text, end) == '(';
					String exactKey = meaningfulIdentifier(normalized) ? normalized : "";
					String key = call ? "call" : "id";
					String sequenceKey = call ? "CALL" : "ID";
					double weight = call ? 0.45 : 0.15;
					if (!exactKey.isBlank()) {
						key += ":" + exactKey;
						weight = call ? 0.85 : 0.45;
					}
					tokens.add(new Token(key, sequenceKey, weight, index, end, false));
				}
				index = end;
				continue;
			}
			if (Character.isDigit(c)) {
				int end = index + 1;
				while (end < text.length()) {
					char next = text.charAt(end);
					if (!Character.isLetterOrDigit(next) && next != '_' && next != '.') {
						break;
					}
					end++;
				}
				String number = text.substring(index, end).toLowerCase(Locale.ROOT);
				tokens.add(new Token("num:" + number, "NUM", commonNumber(number) ? 0.45 : 1.2,
					index, end, false));
				index = end;
				continue;
			}
			String operator = scanOperator(text, index);
			if (operator != null) {
				tokens.add(new Token("op:" + operator, "op:" + operator, 0.75, index,
					index + operator.length(), false));
				index += operator.length();
				continue;
			}
			double weight = "{}[]()".indexOf(c) >= 0 ? 0.35 : 0.2;
			boolean segmentEnd = c == ';' || c == '{' || c == '}';
			tokens.add(new Token("p:" + c, "p:" + c, weight, index, index + 1, segmentEnd));
			index++;
		}
		return tokens;
	}

	private static ScoredPair score(Candidate left, Candidate right) {
		double sharedWeight = sharedWeight(left.weights(), right.weights());
		if (sharedWeight < MIN_SHARED_WEIGHT || !hasStrongSharedToken(left, right)) {
			return null;
		}
		double cosine = weightedCosine(left.weights(), right.weights());
		double lcs = sequenceSimilarity(left.sequence(), right.sequence());
		double lengthBalance = lengthBalance(left.tokens().size(), right.tokens().size());
		double confidence = (0.68 * cosine) + (0.24 * lcs) + (0.08 * lengthBalance);
		if (confidence < HIGH_CONFIDENCE_THRESHOLD) {
			return null;
		}
		return new ScoredPair(left, right, confidence);
	}

	private static ScoredPair scoreAnchored(Candidate left, Candidate right,
			Set<String> anchors) {
		double anchorStrength = anchorStrength(anchors);
		double sharedWeight = sharedWeight(left.weights(), right.weights());
		if (anchorStrength < MIN_ANCHOR_STRENGTH || sharedWeight < anchorStrength) {
			return null;
		}
		double cosine = weightedCosine(left.weights(), right.weights());
		double lcs = sequenceSimilarity(left.sequence(), right.sequence());
		double lengthBalance = lengthBalance(left.tokens().size(), right.tokens().size());
		double anchorFactor = Math.min(1.0, anchorStrength / 4.5);
		double confidence = (0.50 * anchorFactor) + (0.24 * cosine) + (0.18 * lcs) +
			(0.08 * lengthBalance);
		if (anchors.stream().anyMatch(SimilarRegionMatcher::isStrongLiteralAnchor)) {
			confidence = Math.max(confidence, 0.84 + (0.06 * cosine) + (0.04 * lcs) +
				(0.02 * lengthBalance));
		}
		if (confidence < HIGH_CONFIDENCE_THRESHOLD) {
			return null;
		}
		return new ScoredPair(left, right, Math.min(0.99, confidence));
	}

	private static boolean hasStrongSharedToken(Candidate left, Candidate right) {
		Set<String> rightKeys = right.weights().keySet();
		for (Token token : left.tokens()) {
			String key = token.key();
			if (rightKeys.contains(key) && (key.startsWith("kw:") || key.startsWith("literal:") ||
				key.startsWith("num:") || key.startsWith("call:") || key.startsWith("op:"))) {
				return true;
			}
		}
		return false;
	}

	private static double sharedWeight(Map<String, Double> left, Map<String, Double> right) {
		double shared = 0;
		for (Map.Entry<String, Double> entry : left.entrySet()) {
			Double rightWeight = right.get(entry.getKey());
			if (rightWeight != null) {
				shared += Math.min(entry.getValue(), rightWeight);
			}
		}
		return shared;
	}

	private static Set<String> anchorKeys(Segment segment) {
		Set<String> anchors = new HashSet<>();
		List<String> pattern = new ArrayList<>();
		boolean hasSpecific = false;
		boolean hasControl = false;
		boolean hasOperator = false;
		for (Token token : segment.tokens()) {
			String key = token.key();
			if (isStrongLiteralAnchor(key)) {
				anchors.add(key);
				pattern.add("lit");
				hasSpecific = true;
			}
			else if (key.startsWith("call:")) {
				anchors.add(key);
				pattern.add(key);
				hasSpecific = true;
			}
			else if (key.startsWith("num:") && !commonNumber(key.substring("num:".length()))) {
				anchors.add(key);
				pattern.add(key);
				hasSpecific = true;
			}
			else if (key.startsWith("kw:") && STRUCTURAL_KEYWORDS.contains(key.substring(3))) {
				pattern.add(key);
				hasControl = true;
			}
			else if (key.startsWith("op:")) {
				pattern.add(key);
				hasOperator = true;
			}
		}
		if (hasSpecific && (hasControl || hasOperator) && pattern.size() >= 3) {
			anchors.add("pattern:" + String.join(" ", pattern));
		}
		return anchors;
	}

	private static double anchorStrength(Set<String> anchors) {
		double strength = 0;
		for (String anchor : anchors) {
			strength += anchorStrength(anchor);
		}
		return strength;
	}

	private static double anchorStrength(String anchor) {
		if (anchor.startsWith("literal:")) {
			return isStrongLiteralAnchor(anchor) ? 3.4 : 0.0;
		}
		if (anchor.startsWith("call:")) {
			return 1.6;
		}
		if (anchor.startsWith("num:")) {
			return 1.8;
		}
		if (anchor.startsWith("pattern:")) {
			return 1.4;
		}
		return 0.0;
	}

	private static boolean isStrongLiteralAnchor(String key) {
		if (!key.startsWith("literal:")) {
			return false;
		}
		String literal = key.substring("literal:".length());
		if (literal.length() < 2) {
			return false;
		}
		char quote = literal.charAt(0);
		int end = literal.length();
		if (end > 1 && literal.charAt(end - 1) == quote) {
			end--;
		}
		String body = literal.substring(1, end);
		long informativeChars = body.chars()
				.filter(ch -> Character.isLetterOrDigit(ch) || ch == '_' || ch == '-' || ch == '.')
				.count();
		if (informativeChars < 4) {
			return false;
		}
		return !body.matches("%[0-9.$# +\\-]*[diouxXfFeEgGaAcspn]");
	}

	private static double weightedCosine(Map<String, Double> left, Map<String, Double> right) {
		double dot = 0;
		for (Map.Entry<String, Double> entry : left.entrySet()) {
			Double rightWeight = right.get(entry.getKey());
			if (rightWeight != null) {
				dot += entry.getValue() * rightWeight;
			}
		}
		double leftNorm = norm(left);
		double rightNorm = norm(right);
		if (leftNorm == 0 || rightNorm == 0) {
			return 0;
		}
		return dot / (leftNorm * rightNorm);
	}

	private static double norm(Map<String, Double> weights) {
		double sum = 0;
		for (double weight : weights.values()) {
			sum += weight * weight;
		}
		return Math.sqrt(sum);
	}

	private static double sequenceSimilarity(List<String> left, List<String> right) {
		if (left.isEmpty() || right.isEmpty()) {
			return 0;
		}
		int[][] rows = new int[2][right.size() + 1];
		for (int leftIndex = 1; leftIndex <= left.size(); leftIndex++) {
			int current = leftIndex & 1;
			int previous = current ^ 1;
			for (int rightIndex = 1; rightIndex <= right.size(); rightIndex++) {
				if (left.get(leftIndex - 1).equals(right.get(rightIndex - 1))) {
					rows[current][rightIndex] = rows[previous][rightIndex - 1] + 1;
				}
				else {
					rows[current][rightIndex] =
						Math.max(rows[previous][rightIndex], rows[current][rightIndex - 1]);
				}
			}
		}
		int lcs = rows[left.size() & 1][right.size()];
		return (2.0 * lcs) / (left.size() + right.size());
	}

	private static double lengthBalance(int leftSize, int rightSize) {
		return Math.min(leftSize, rightSize) / (double) Math.max(leftSize, rightSize);
	}

	private static boolean overlapsAny(TextRange range, List<TextRange> used) {
		for (TextRange other : used) {
			if (range.overlaps(other)) {
				return true;
			}
		}
		return false;
	}

	private static TextRange expandToLineBoundaries(String text, TextRange range) {
		int start = Math.max(0, range.start());
		while (start > 0 && text.charAt(start - 1) != '\n' && text.charAt(start - 1) != '\r') {
			start--;
		}
		int end = Math.min(text.length(), range.end());
		while (end < text.length() && text.charAt(end) != '\n' && text.charAt(end) != '\r') {
			end++;
		}
		if (end < text.length()) {
			end++;
		}
		return new TextRange(start, end);
	}

	private static char nextNonWhitespace(String text, int index) {
		while (index < text.length()) {
			char c = text.charAt(index);
			if (!Character.isWhitespace(c)) {
				return c;
			}
			index++;
		}
		return '\0';
	}

	private static boolean meaningfulIdentifier(String identifier) {
		if (identifier.length() < 3) {
			return false;
		}
		return !identifier.matches(
			"(param|local|ivar|uvar|bvar|cvar|lvar|dvar|fvar)_?[0-9a-f]+") &&
			!identifier.matches("(fun|dat|lab|unk)_[0-9a-f]+") &&
			!identifier.startsWith("unaff_") &&
			!identifier.startsWith("extraout_") &&
			!identifier.startsWith("in_");
	}

	private static boolean commonNumber(String number) {
		return number.equals("0") || number.equals("1") || number.equals("0x0") ||
			number.equals("0x1");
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

	public record SimilarRegion(TextRange left, TextRange right, double confidence) {
	}

	public record TextRange(int start, int end) {
		public int length() {
			return end - start;
		}

		private boolean overlaps(TextRange other) {
			return start < other.end() && other.start() < end;
		}
	}

	private record Segment(TextRange range, List<Token> tokens) {
	}

	private record Token(
		String key,
		String sequenceKey,
		double weight,
		int start,
		int end,
		boolean endsSegment) {
	}

	private record Candidate(
		TextRange range,
		List<Token> tokens,
		Map<String, Double> weights,
		List<String> sequence,
		double informativeness) {

		private static Candidate create(TextRange range, List<Token> tokens) {
			return new Candidate(range, tokens, weights(tokens), sequence(tokens),
				computeInformativeness(tokens));
		}

		private static Map<String, Double> weights(List<Token> tokens) {
			Map<String, Double> weights = new HashMap<>();
			for (Token token : tokens) {
				weights.merge(token.key(), token.weight(), Double::sum);
			}
			return weights;
		}

		private static List<String> sequence(List<Token> tokens) {
			List<String> sequence = new ArrayList<>(tokens.size());
			for (Token token : tokens) {
				sequence.add(token.sequenceKey());
			}
			return sequence;
		}

		private static double computeInformativeness(List<Token> tokens) {
			Set<String> unique = new HashSet<>();
			double total = 0;
			for (Token token : tokens) {
				unique.add(token.key());
				total += token.weight();
			}
			return total + (unique.size() * 0.2);
		}
	}

	private record ScoredPair(Candidate left, Candidate right, double confidence) {
	}
}
