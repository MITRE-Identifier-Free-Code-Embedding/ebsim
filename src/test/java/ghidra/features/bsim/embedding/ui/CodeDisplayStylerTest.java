package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.Color;
import java.util.HashSet;
import java.util.List;

import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultStyledDocument;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.naming.SimilarRegionMatcher;
import ghidra.features.bsim.embedding.naming.SimilarRegionMatcher.SimilarRegion;
import ghidra.features.bsim.embedding.ui.CodeDisplayStyler.HighlightedRegion;

class CodeDisplayStylerTest {

	private static final String HEADER = "Header line\nAnother header line\n";

	// The last block shares a call, an uncommon constant and a string, so the matcher ranks it
	// first by confidence even though it is lowest in the pane.
	private static final String PSEUDO_C = """
		int FUN_1000(int param_1) {
		  if (param_1 > 10) {
		    local_10 = param_1 ^ 0x11;
		    sink(local_10);
		  }
		  if (param_1 > 20) {
		    local_14 = param_1 + 0x22;
		    sink(local_14);
		  }
		  if (param_1 > 30) {
		    local_18 = param_1 - 0x33;
		    sink(local_18);
		  }
		  if (param_1 > 40) {
		    local_1c = crc32(param_1, 0xedb88320);
		    FUN_2000("certificate verify failed");
		  }
		  return param_1;
		}
		""";

	private static final String SOURCE = """
		int process(int value) {
		  if (value > 10) {
		    first = value ^ 0x11;
		    sink(first);
		  }
		  if (value > 20) {
		    second = value + 0x22;
		    sink(second);
		  }
		  if (value > 30) {
		    third = value - 0x33;
		    sink(third);
		  }
		  if (value > 40) {
		    fourth = crc32(value, 0xedb88320);
		    report_error("certificate verify failed");
		  }
		  return value;
		}
		""";

	private static StyledDocument document(String prefix, String code)
			throws BadLocationException {
		DefaultStyledDocument document = new DefaultStyledDocument();
		document.insertString(0, prefix + code, null);
		return document;
	}

	private static List<SimilarRegion> pairs(List<HighlightedRegion> regions) {
		return regions.stream().map(HighlightedRegion::pair).toList();
	}

	private static Color background(StyledDocument document, int offset) {
		return StyleConstants.getBackground(document.getCharacterElement(offset).getAttributes());
	}

	@Test
	void fixtureMatcherOrderIsNotTopToBottom() {
		List<SimilarRegion> raw = SimilarRegionMatcher.findHighConfidenceRegions(PSEUDO_C, SOURCE);
		List<Integer> starts = raw.stream().map(r -> r.left().start()).toList();
		assertTrue(raw.size() >= 3, "fixture should produce several regions");
		assertNotEquals(starts.stream().sorted().toList(), starts,
			"fixture must exercise reordering: matcher output is ordered by confidence");
	}

	@Test
	void returnsRegionsSortedTopToBottomByQueryStart() throws BadLocationException {
		StyledDocument left = document(HEADER, PSEUDO_C);
		StyledDocument right = document(HEADER, SOURCE);

		List<SimilarRegion> regions = pairs(CodeDisplayStyler.applySimilarRegionHighlights(left,
			HEADER.length(), PSEUDO_C, right, HEADER.length(), SOURCE));

		List<SimilarRegion> raw = SimilarRegionMatcher.findHighConfidenceRegions(PSEUDO_C, SOURCE);
		assertEquals(new HashSet<>(raw), new HashSet<>(regions));
		List<Integer> starts = regions.stream().map(r -> r.left().start()).toList();
		assertEquals(starts.stream().sorted().toList(), starts);
	}

	@Test
	void eachRegionCarriesTheColorItIsPaintedWithOnBothSides() throws BadLocationException {
		StyledDocument left = document(HEADER, PSEUDO_C);
		StyledDocument right = document(HEADER, SOURCE);

		List<HighlightedRegion> regions = CodeDisplayStyler.applySimilarRegionHighlights(left,
			HEADER.length(), PSEUDO_C, right, HEADER.length(), SOURCE);

		for (int index = 0; index < regions.size(); index++) {
			HighlightedRegion region = regions.get(index);
			assertEquals(region.color(),
				background(left, HEADER.length() + region.pair().left().start()),
				"query pane color of region " + index);
			assertEquals(region.color(),
				background(right, HEADER.length() + region.pair().right().start()),
				"match pane color of region " + index);
		}
	}

	@Test
	void paletteCyclesInTopToBottomOrder() throws BadLocationException {
		List<HighlightedRegion> regions = CodeDisplayStyler.applySimilarRegionHighlights(
			document(HEADER, PSEUDO_C), HEADER.length(), PSEUDO_C, document(HEADER, SOURCE),
			HEADER.length(), SOURCE);

		for (int index = 0; index < regions.size(); index++) {
			assertEquals(CodeDisplayStyler.similarRegionColor(index), regions.get(index).color(),
				"color of region " + index);
		}
	}

	@Test
	void leavesTextOutsideRegionsUncolored() throws BadLocationException {
		StyledDocument left = document(HEADER, PSEUDO_C);
		StyledDocument right = document(HEADER, SOURCE);

		List<SimilarRegion> regions = pairs(CodeDisplayStyler.applySimilarRegionHighlights(left,
			HEADER.length(), PSEUDO_C, right, HEADER.length(), SOURCE));

		assertFalse(left.getCharacterElement(0).getAttributes()
				.isDefined(StyleConstants.Background), "header");
		int gaps = 0;
		for (int index = 1; index < regions.size(); index++) {
			int gapStart = regions.get(index - 1).left().end();
			if (gapStart < regions.get(index).left().start()) {
				gaps++;
				assertFalse(left.getCharacterElement(HEADER.length() + gapStart).getAttributes()
						.isDefined(StyleConstants.Background), "gap after region " + (index - 1));
			}
		}
		assertTrue(gaps > 0, "fixture should leave code between regions");
	}

	@Test
	void truncatedDocumentDoesNotThrow() throws BadLocationException {
		StyledDocument left = document(HEADER, PSEUDO_C.substring(0, 40));
		StyledDocument right = document(HEADER, SOURCE.substring(0, 40));

		List<HighlightedRegion> regions = assertDoesNotThrow(() ->
			CodeDisplayStyler.applySimilarRegionHighlights(left, HEADER.length(), PSEUDO_C, right,
				HEADER.length(), SOURCE));
		assertFalse(regions.isEmpty());
	}

	@Test
	void noRegionsReturnsEmptyList() throws BadLocationException {
		StyledDocument left = document("", "int a;\n");
		StyledDocument right = document("", "void b(void) {}\n");

		assertTrue(CodeDisplayStyler.applySimilarRegionHighlights(left, 0, "int a;\n", right, 0,
			"void b(void) {}\n").isEmpty());
	}

	@Test
	void similarRegionColorCyclesThroughThePalette() {
		Color first = CodeDisplayStyler.similarRegionColor(0);
		assertNotEquals(first, CodeDisplayStyler.similarRegionColor(1));
		int paletteSize = 1;
		while (!CodeDisplayStyler.similarRegionColor(paletteSize).equals(first)) {
			paletteSize++;
			assertTrue(paletteSize < 100, "palette should cycle");
		}
		for (int index = 0; index < paletteSize; index++) {
			assertEquals(CodeDisplayStyler.similarRegionColor(index),
				CodeDisplayStyler.similarRegionColor(index + paletteSize));
		}
	}
}
