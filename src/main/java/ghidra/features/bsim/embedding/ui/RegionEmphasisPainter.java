package ghidra.features.bsim.embedding.ui;

import java.awt.Color;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.Rectangle;
import java.awt.Shape;
import java.awt.geom.Rectangle2D;
import java.util.ArrayList;
import java.util.List;

import javax.swing.text.BadLocationException;
import javax.swing.text.Caret;
import javax.swing.text.Highlighter;
import javax.swing.text.JTextComponent;
import javax.swing.text.LayeredHighlighter;
import javax.swing.text.Position;
import javax.swing.text.View;

/**
 * Paints the current similar-region pair as a full-width band in the region's color darkened
 * about 12%, outlined with a 1px border in a darker shade.
 * <p>
 * Region colors are character background attributes, and glyph views paint those over ordinary
 * (non-layered) highlights. So the band is painted in two passes: this layered painter fills and
 * outlines each text fragment after its attribute background, and {@link #backdrop()} paints
 * the whole band under the text so the area past line ends is covered too. Install both.
 * <p>
 * The layered pass leaves a visible selection unfilled, so selected text inside the region keeps
 * its selection highlight.
 */
final class RegionEmphasisPainter extends LayeredHighlighter.LayerPainter {

	private static final float FILL_FACTOR = 0.88f;
	private static final float BORDER_FACTOR = 0.6f;

	private final Color fill;
	private final Color border;
	private final int start;
	private final int end;
	/** Band from the last layout, reused until the component is resized. */
	private Rectangle cachedBand;
	private int cachedWidth = -1;
	private int cachedHeight = -1;

	/**
	 * @param base the region's highlight color
	 * @param start document offset of the region start
	 * @param end document offset just past the region end
	 */
	RegionEmphasisPainter(Color base, int start, int end) {
		this.fill = fillColor(base);
		this.border = borderColor(base);
		this.start = start;
		this.end = end;
	}

	static Color fillColor(Color base) {
		return scale(base, FILL_FACTOR);
	}

	static Color borderColor(Color base) {
		return scale(base, BORDER_FACTOR);
	}

	private static Color scale(Color color, float factor) {
		return new Color(Math.round(color.getRed() * factor), Math.round(color.getGreen() * factor),
			Math.round(color.getBlue() * factor), color.getAlpha());
	}

	/** Non-layered pass that paints the whole band beneath the text. */
	Highlighter.HighlightPainter backdrop() {
		return (g, p0, p1, bounds, c) -> {
			Rectangle band = band(c);
			if (band != null) {
				paintBand(g, band, band, band);
			}
		};
	}

	@Override
	public Shape paintLayer(Graphics g, int offs0, int offs1, Shape bounds, JTextComponent c,
			View view) {
		Rectangle fragment = fragmentBounds(offs0, offs1, bounds, view);
		if (fragment == null) {
			return null;
		}
		Rectangle band = band(c);
		Rectangle outline = band == null ? fragment : band;
		int selectionStart = Math.max(offs0, c.getSelectionStart());
		int selectionEnd = Math.min(offs1, c.getSelectionEnd());
		if (!isSelectionShown(c) || selectionStart >= selectionEnd) {
			paintBand(g, fragment, outline, fragment);
			return fragment;
		}
		// Leave the selected part unfilled: layered highlights paint in reverse order of addition,
		// so this pass can come after the selection's and would otherwise hide it.
		List<Rectangle> unselected = new ArrayList<>(2);
		if (offs0 < selectionStart) {
			addIfPresent(unselected, fragmentBounds(offs0, selectionStart, bounds, view));
		}
		if (selectionEnd < offs1) {
			addIfPresent(unselected, fragmentBounds(selectionEnd, offs1, bounds, view));
		}
		paintBand(g, fragment, outline, unselected.toArray(Rectangle[]::new));
		return fragment;
	}

	@Override
	public void paint(Graphics g, int p0, int p1, Shape bounds, JTextComponent c) {
		// Only reached if the highlighter does not draw layered highlights.
		backdrop().paint(g, p0, p1, bounds, c);
	}

	private static boolean isSelectionShown(JTextComponent c) {
		Caret caret = c.getCaret();
		return caret != null && caret.isSelectionVisible();
	}

	private static void addIfPresent(List<Rectangle> rectangles, Rectangle rectangle) {
		if (rectangle != null) {
			rectangles.add(rectangle);
		}
	}

	/** Fills each of {@code fills} and outlines {@code band}, all clipped to {@code clip}. */
	private void paintBand(Graphics g, Rectangle clip, Rectangle band, Rectangle... fills) {
		Graphics2D graphics = (Graphics2D) g.create();
		try {
			graphics.clip(clip);
			graphics.setColor(fill);
			for (Rectangle area : fills) {
				graphics.fill(area);
			}
			graphics.setColor(border);
			graphics.drawRect(band.x, band.y, band.width - 1, band.height - 1);
		}
		finally {
			graphics.dispose();
		}
	}

	private static Rectangle fragmentBounds(int offs0, int offs1, Shape bounds, View view) {
		if (offs0 == view.getStartOffset() && offs1 == view.getEndOffset()) {
			return new Rectangle(bounds.getBounds());
		}
		try {
			Shape shape = view.modelToView(offs0, Position.Bias.Forward, offs1,
				Position.Bias.Backward, bounds);
			return shape == null ? null : new Rectangle(shape.getBounds());
		}
		catch (BadLocationException e) {
			return null;
		}
	}

	/**
	 * Full-width rectangle covering every line of the region, or null if it cannot be placed.
	 * Both passes ask for it for every text fragment on every repaint, so it is computed once
	 * per component size. The panes' documents are read-only and are replaced only after the
	 * emphasis is removed, so the size is the only thing that moves the band.
	 */
	private Rectangle band(JTextComponent c) {
		if (c.getWidth() != cachedWidth || c.getHeight() != cachedHeight) {
			cachedBand = computeBand(c);
			cachedWidth = c.getWidth();
			cachedHeight = c.getHeight();
		}
		return cachedBand;
	}

	private Rectangle computeBand(JTextComponent c) {
		int length = c.getDocument().getLength();
		int p0 = Math.max(0, Math.min(start, length));
		int p1 = Math.min(end, length);
		if (p1 <= p0) {
			return null;
		}
		try {
			Rectangle2D first = c.modelToView2D(p0);
			Rectangle2D last = c.modelToView2D(p1 - 1);
			if (first == null || last == null) {
				return null;
			}
			Insets insets = c.getInsets();
			int width = c.getWidth() - insets.left - insets.right;
			int top = (int) Math.floor(first.getY());
			int bottom = (int) Math.ceil(last.getMaxY());
			if (width <= 0 || bottom <= top) {
				return null;
			}
			return new Rectangle(insets.left, top, width, bottom - top);
		}
		catch (BadLocationException e) {
			return null;
		}
	}
}
