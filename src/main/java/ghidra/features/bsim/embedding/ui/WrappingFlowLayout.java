package ghidra.features.bsim.embedding.ui;

import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Insets;

/**
 * A {@link FlowLayout} that reports the size of the rows it wraps onto.
 * <p>
 * FlowLayout already moves components onto more rows when its container is too narrow, but
 * its preferred size is always a single row, so a parent layout gives it one row of height and
 * the wrapped rows are hidden. This layout reports the height its rows need at the container's
 * current width, and a minimum size just wide enough for its widest component, with the rows
 * that width needs. Rows are filled by the same rule {@link FlowLayout#layoutContainer} uses, so
 * the reported sizes match the layout. Baseline alignment is not supported.
 */
final class WrappingFlowLayout extends FlowLayout {

	WrappingFlowLayout(int align, int hgap, int vgap) {
		super(align, hgap, vgap);
	}

	@Override
	public Dimension preferredLayoutSize(Container target) {
		synchronized (target.getTreeLock()) {
			// A container that has not been laid out yet has no width: report a single row.
			int width = target.getWidth();
			return layoutSize(target, width > 0 ? width : Integer.MAX_VALUE);
		}
	}

	@Override
	public Dimension minimumLayoutSize(Container target) {
		synchronized (target.getTreeLock()) {
			int widest = 0;
			for (Component component : target.getComponents()) {
				if (component.isVisible()) {
					widest = Math.max(widest, component.getPreferredSize().width);
				}
			}
			int width = widest + horizontalSpace(target);
			return new Dimension(width, layoutSize(target, width).height);
		}
	}

	/** The size of the rows the components fill when the container is {@code width} wide. */
	private Dimension layoutSize(Container target, int width) {
		Insets insets = target.getInsets();
		int maxRowWidth = width - horizontalSpace(target);
		int widestRow = 0;
		int rowsHeight = 0;
		int rows = 0;
		int rowWidth = 0;
		int rowHeight = 0;
		for (Component component : target.getComponents()) {
			if (!component.isVisible()) {
				continue;
			}
			Dimension size = component.getPreferredSize();
			// FlowLayout starts a new row when the component itself does not fit, before
			// adding the gap in front of it; match that so the row count agrees.
			if (rowWidth > 0 && rowWidth + size.width > maxRowWidth) {
				widestRow = Math.max(widestRow, rowWidth);
				rowsHeight += rowHeight;
				rows++;
				rowWidth = 0;
				rowHeight = 0;
			}
			rowWidth += (rowWidth > 0 ? getHgap() : 0) + size.width;
			rowHeight = Math.max(rowHeight, size.height);
		}
		if (rowWidth > 0) {
			widestRow = Math.max(widestRow, rowWidth);
			rowsHeight += rowHeight;
			rows++;
		}
		return new Dimension(widestRow + horizontalSpace(target),
			rowsHeight + getVgap() * (Math.max(rows, 1) + 1) + insets.top + insets.bottom);
	}

	/** Insets plus the gap FlowLayout leaves at each end of a row. */
	private int horizontalSpace(Container target) {
		Insets insets = target.getInsets();
		return insets.left + insets.right + 2 * getHgap();
	}
}
