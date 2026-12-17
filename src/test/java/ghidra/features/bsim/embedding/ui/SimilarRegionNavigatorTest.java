package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.Color;
import java.util.List;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.naming.SimilarRegionMatcher.SimilarRegion;
import ghidra.features.bsim.embedding.naming.SimilarRegionMatcher.TextRange;
import ghidra.features.bsim.embedding.ui.CodeDisplayStyler.HighlightedRegion;

class SimilarRegionNavigatorTest {

	private static HighlightedRegion region(int leftStart) {
		return new HighlightedRegion(new SimilarRegion(new TextRange(leftStart, leftStart + 5),
			new TextRange(leftStart + 100, leftStart + 105), 0.9), new Color(leftStart, 0, 0));
	}

	private static SimilarRegionNavigator three() {
		return new SimilarRegionNavigator(List.of(region(10), region(30), region(50)));
	}

	private static int start(HighlightedRegion region) {
		return region.pair().left().start();
	}

	@Test
	void visitsRegionsInTheGivenOrder() {
		SimilarRegionNavigator nav =
			new SimilarRegionNavigator(List.of(region(50), region(10), region(30)));
		assertEquals(50, start(nav.next().orElseThrow()));
		assertEquals(10, start(nav.next().orElseThrow()));
		assertEquals(30, start(nav.next().orElseThrow()));
	}

	@Test
	void carriesEachRegionsColor() {
		SimilarRegionNavigator nav = three();
		assertEquals(new Color(10, 0, 0), nav.next().orElseThrow().color());
		assertEquals(new Color(50, 0, 0), nav.previous().orElseThrow().color());
	}

	@Test
	void nextFromNoneIsFirst() {
		SimilarRegionNavigator nav = three();
		assertEquals(10, start(nav.next().orElseThrow()));
		assertEquals(0, nav.currentIndex());
	}

	@Test
	void previousFromNoneIsLast() {
		SimilarRegionNavigator nav = three();
		assertEquals(50, start(nav.previous().orElseThrow()));
		assertEquals(2, nav.currentIndex());
	}

	@Test
	void nextWrapsToFirst() {
		SimilarRegionNavigator nav = three();
		nav.previous();
		assertEquals(10, start(nav.next().orElseThrow()));
	}

	@Test
	void previousWrapsToLast() {
		SimilarRegionNavigator nav = three();
		nav.next();
		assertEquals(50, start(nav.previous().orElseThrow()));
	}

	@Test
	void singleRegionStays() {
		SimilarRegionNavigator nav = new SimilarRegionNavigator(List.of(region(7)));
		assertEquals(7, start(nav.next().orElseThrow()));
		assertEquals(7, start(nav.next().orElseThrow()));
		assertEquals(7, start(nav.previous().orElseThrow()));
		assertEquals(0, nav.currentIndex());
	}

	@Test
	void emptyNavigatorReturnsEmptyAndLabel() {
		SimilarRegionNavigator nav = SimilarRegionNavigator.empty();
		assertEquals(0, nav.count());
		assertTrue(nav.next().isEmpty());
		assertTrue(nav.previous().isEmpty());
		assertTrue(nav.current().isEmpty());
		assertEquals(-1, nav.currentIndex());
		assertEquals("No similar regions", nav.positionLabel());
	}

	@Test
	void labels() {
		SimilarRegionNavigator nav = three();
		assertEquals("Region 0 of 3", nav.positionLabel());
		nav.next();
		nav.next();
		assertEquals("Region 2 of 3", nav.positionLabel());
	}
}
