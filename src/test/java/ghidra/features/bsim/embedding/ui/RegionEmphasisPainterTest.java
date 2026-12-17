package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.geom.Rectangle2D;
import java.awt.image.BufferedImage;

import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultCaret;
import javax.swing.text.Highlighter;
import javax.swing.text.LayeredHighlighter;

import org.junit.jupiter.api.Test;

class RegionEmphasisPainterTest {

	@Test
	void fillIsBaseDarkenedAboutTwelvePercent() {
		Color base = new Color(255, 253, 232);
		Color fill = RegionEmphasisPainter.fillColor(base);
		assertEquals(Math.round(255 * 0.88f), fill.getRed());
		assertEquals(Math.round(253 * 0.88f), fill.getGreen());
		assertEquals(Math.round(232 * 0.88f), fill.getBlue());
	}

	@Test
	void borderIsDarkerThanFill() {
		Color base = new Color(244, 248, 255);
		Color fill = RegionEmphasisPainter.fillColor(base);
		Color border = RegionEmphasisPainter.borderColor(base);
		assertTrue(border.getRed() < fill.getRed());
		assertTrue(border.getGreen() < fill.getGreen());
		assertTrue(border.getBlue() < fill.getBlue());
	}

	@Test
	void everyPaletteColorGetsAVisibleEmphasis() {
		for (int index = 0; index < 5; index++) {
			Color base = CodeDisplayStyler.similarRegionColor(index);
			assertNotEquals(base, RegionEmphasisPainter.fillColor(base), "palette index " + index);
		}
	}

	@Test
	void glyphPassIsLayeredAndBackdropIsNot() {
		RegionEmphasisPainter painter = new RegionEmphasisPainter(Color.YELLOW, 0, 10);
		assertInstanceOf(LayeredHighlighter.LayerPainter.class, painter,
			"glyph pass must be layered so it paints after attribute backgrounds");
		assertFalse(painter.backdrop() instanceof LayeredHighlighter.LayerPainter,
			"backdrop pass must be non-layered so it covers the band beyond line ends");
	}

	private static final Color BASE = new Color(244, 248, 255);
	/** Ten lines, each a letter followed by spaces, so sampled pixels never land on a glyph. */
	private static final String TEXT = "a          b\n".repeat(10);
	private static final int LINE = 13;
	private static final Color SELECTION = new Color(40, 120, 200);

	/** Counts layout lookups made through the component, as the emphasis band does. */
	private static final class CountingPane extends JTextPane {
		int modelToViewCalls;

		@Override
		public Rectangle2D modelToView2D(int pos) throws BadLocationException {
			modelToViewCalls++;
			return super.modelToView2D(pos);
		}
	}

	private interface SwingTest {
		void run() throws Exception;
	}

	/** Runs {@code test} on the event dispatch thread, where the caret also repaints. */
	private static void onEdt(SwingTest test) throws Exception {
		Exception[] failure = new Exception[1];
		Error[] error = new Error[1];
		SwingUtilities.invokeAndWait(() -> {
			try {
				test.run();
			}
			catch (Exception e) {
				failure[0] = e;
			}
			catch (Error e) {
				error[0] = e;
			}
		});
		if (error[0] != null) {
			throw error[0];
		}
		if (failure[0] != null) {
			throw failure[0];
		}
	}

	/** A pane with a plain caret and a fixed selection color, whatever the look and feel. */
	private static CountingPane pane() {
		CountingPane pane = new CountingPane();
		pane.setCaret(new DefaultCaret());
		pane.setSelectionColor(SELECTION);
		pane.setText(TEXT);
		pane.setSize(300, 400);
		return pane;
	}

	private static void emphasize(JTextPane pane, int start, int end) throws BadLocationException {
		RegionEmphasisPainter painter = new RegionEmphasisPainter(BASE, start, end);
		Highlighter highlighter = pane.getHighlighter();
		highlighter.addHighlight(start, end, painter.backdrop());
		highlighter.addHighlight(start, end, painter);
	}

	private static BufferedImage render(JTextPane pane) {
		BufferedImage image =
			new BufferedImage(pane.getWidth(), pane.getHeight(), BufferedImage.TYPE_INT_RGB);
		Graphics2D graphics = image.createGraphics();
		try {
			pane.paint(graphics);
		}
		finally {
			graphics.dispose();
		}
		return image;
	}

	/** Color painted in the middle of the character cell at {@code offset}. */
	private static Color colorAt(BufferedImage image, JTextPane pane, int offset)
			throws BadLocationException {
		Rectangle2D start = pane.modelToView2D(offset);
		Rectangle2D end = pane.modelToView2D(offset + 1);
		int x = (int) ((start.getX() + end.getX()) / 2);
		int y = (int) start.getCenterY();
		return new Color(image.getRGB(x, y));
	}

	private static void select(JTextPane pane, int start, int end) {
		pane.getCaret().setSelectionVisible(true);
		pane.select(start, end);
	}

	@Test
	void emphasisFillsTheRegion() throws Exception {
		onEdt(() -> {
			CountingPane pane = pane();
			emphasize(pane, 0, TEXT.length());
			assertEquals(RegionEmphasisPainter.fillColor(BASE), colorAt(render(pane), pane, 3));
		});
	}

	@Test
	void selectionMadeBeforeEmphasisStaysVisible() throws Exception {
		onEdt(() -> {
			CountingPane pane = pane();
			select(pane, 3, 7);
			emphasize(pane, 0, TEXT.length());

			BufferedImage image = render(pane);
			assertEquals(SELECTION, colorAt(image, pane, 4), "selected text");
			assertEquals(RegionEmphasisPainter.fillColor(BASE), colorAt(image, pane, 9),
				"unselected text in the region");
		});
	}

	@Test
	void selectionMadeAfterEmphasisStaysVisible() throws Exception {
		onEdt(() -> {
			CountingPane pane = pane();
			emphasize(pane, 0, TEXT.length());
			select(pane, 3, 7);

			BufferedImage image = render(pane);
			assertEquals(SELECTION, colorAt(image, pane, 4), "selected text");
			assertEquals(RegionEmphasisPainter.fillColor(BASE), colorAt(image, pane, 9),
				"unselected text in the region");
		});
	}

	@Test
	void bandIsNotRecomputedForEveryFragmentOrRepaint() throws Exception {
		onEdt(() -> {
			CountingPane pane = pane();
			emphasize(pane, 0, TEXT.length());
			render(pane);
			pane.modelToViewCalls = 0;

			render(pane);
			render(pane);
			assertEquals(0, pane.modelToViewCalls, "an unchanged layout reuses the band");
		});
	}

	@Test
	void bandFollowsALayoutChange() throws Exception {
		onEdt(() -> {
			CountingPane pane = pane();
			emphasize(pane, 0, LINE);
			render(pane);

			pane.setSize(200, 400);
			BufferedImage image = render(pane);
			assertEquals(RegionEmphasisPainter.fillColor(BASE), colorAt(image, pane, 3));
			assertEquals(RegionEmphasisPainter.borderColor(BASE),
				new Color(image.getRGB(pane.getWidth() - pane.getInsets().right - 1,
					(int) pane.modelToView2D(3).getCenterY())),
				"outline at the new right edge");
		});
	}
}
