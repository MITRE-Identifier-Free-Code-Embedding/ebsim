package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.Dimension;
import java.awt.Point;
import java.awt.Rectangle;

import javax.swing.JPanel;
import javax.swing.JViewport;

import org.junit.jupiter.api.Test;

class RegionScrollTargetTest {

	private static final int LINE = 15;
	private static final int VIEWPORT = 200;
	private static final int DOCUMENT = 3000;

	private static Rectangle target(int regionTop) {
		return EmbeddingBSimResultsProvider.regionScrollTarget(regionTop, LINE, VIEWPORT, DOCUMENT);
	}

	/** Scrolls a viewport of {@link #VIEWPORT} height, starting at {@code fromY}, to the target. */
	private static int scrolledViewTop(int fromY, Rectangle target) {
		JPanel view = new JPanel();
		view.setPreferredSize(new Dimension(400, DOCUMENT));
		view.setSize(400, DOCUMENT);
		JViewport viewport = new JViewport();
		viewport.setView(view);
		viewport.setSize(400, VIEWPORT);
		viewport.setViewPosition(new Point(0, fromY));
		view.scrollRectToVisible(target);
		return viewport.getViewPosition().y;
	}

	@Test
	void targetStartsThreeLinesAboveRegionAndFillsViewport() {
		Rectangle rect = target(1000);
		assertEquals(1000 - 3 * LINE, rect.y);
		assertEquals(VIEWPORT, rect.height);
	}

	@Test
	void downwardMovePutsContextTopAtViewportTop() {
		assertEquals(1000 - 3 * LINE, scrolledViewTop(0, target(1000)));
	}

	@Test
	void upwardMovePutsContextTopAtViewportTop() {
		assertEquals(1000 - 3 * LINE, scrolledViewTop(2000, target(1000)));
	}

	@Test
	void contextIsClampedAtDocumentTop() {
		Rectangle rect = target(20);
		assertEquals(0, rect.y);
		assertEquals(VIEWPORT, rect.height);
	}

	@Test
	void rectIsClampedAtDocumentBottom() {
		Rectangle rect = target(DOCUMENT - 2 * LINE);
		assertEquals(DOCUMENT, rect.y + rect.height);
		assertEquals(DOCUMENT - VIEWPORT, scrolledViewTop(0, rect));
	}
}
