package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Rectangle;

import javax.swing.BorderFactory;
import javax.swing.JPanel;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Size reporting of {@link WrappingFlowLayout}. The {@code test} task forces a non-headless
 * toolkit, so these Swing tests skip when no display is available rather than error.
 */
class WrappingFlowLayoutTest {

	private static final int GAP = 5;
	private static final int INSET = 3;

	@BeforeAll
	static void requireDisplay() {
		assumeTrue(StoredFunctionPickerDialogLayoutTest.hasDisplay(), "needs a display");
	}

	@Test
	void reportsOneRowWhenTheContainerHasNoWidthYet() {
		JPanel panel = panel(box(100, 20), box(100, 30), box(100, 20));
		assertEquals(new Dimension(3 * 100 + 4 * GAP + 2 * INSET, 30 + 2 * GAP + 2 * INSET),
			panel.getPreferredSize());
	}

	@Test
	void preferredHeightCoversEveryWrappedRow() {
		JPanel panel = panel(box(100, 20), box(100, 30), box(100, 20));
		// Room for two boxes per row: [100 100] then [100].
		panel.setSize(2 * 100 + 3 * GAP + 2 * INSET, 1);
		assertEquals(new Dimension(2 * 100 + 3 * GAP + 2 * INSET, 30 + 20 + 3 * GAP + 2 * INSET),
			panel.getPreferredSize());
	}

	@Test
	void minimumSizeFitsTheWidestComponentOnARowOfItsOwn() {
		JPanel panel = panel(box(60, 20), box(150, 25), box(40, 20), box(50, 30));
		// At the widest component's width the rows are [60] [150] [40 50].
		assertEquals(new Dimension(150 + 2 * GAP + 2 * INSET, 20 + 25 + 30 + 4 * GAP + 2 * INSET),
			panel.getMinimumSize());
	}

	@Test
	void ignoresHiddenComponents() {
		Component hidden = box(500, 90);
		hidden.setVisible(false);
		JPanel panel = panel(box(100, 20), hidden);
		assertEquals(new Dimension(100 + 2 * GAP + 2 * INSET, 20 + 2 * GAP + 2 * INSET),
			panel.getPreferredSize());
		assertEquals(panel.getPreferredSize(), panel.getMinimumSize());
	}

	@Test
	void laysOutEveryComponentInsideItsPreferredSize() {
		Component[] boxes = { box(100, 20), box(120, 30), box(80, 20), box(140, 25) };
		JPanel panel = panel(boxes);
		for (int width : new int[] { 160, 230, 260, 360, 600 }) {
			panel.setSize(width, 1);
			panel.setSize(width, panel.getPreferredSize().height);
			panel.doLayout();
			Rectangle area = new Rectangle(panel.getSize());
			for (Component box : boxes) {
				assertTrue(area.contains(box.getBounds()),
					"box " + box.getBounds() + " inside " + area + " at width " + width);
			}
		}
	}

	private static JPanel panel(Component... children) {
		JPanel panel = new JPanel(new WrappingFlowLayout(FlowLayout.LEFT, GAP, GAP));
		panel.setBorder(BorderFactory.createEmptyBorder(INSET, INSET, INSET, INSET));
		for (Component child : children) {
			panel.add(child);
		}
		return panel;
	}

	private static Component box(int width, int height) {
		JPanel box = new JPanel();
		Dimension size = new Dimension(width, height);
		box.setPreferredSize(size);
		box.setMinimumSize(size);
		return box;
	}
}
