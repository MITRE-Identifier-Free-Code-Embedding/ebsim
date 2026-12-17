package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.GraphicsEnvironment;
import java.awt.Insets;
import java.awt.Rectangle;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import javax.swing.AbstractButton;
import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;

/**
 * Checks that every control above the stored-function table is fully visible, and not
 * covered by the Database line, at the picker's default size, at its minimum size, and at
 * sampled widths in between, including when the window frame takes side insets (as on Windows
 * and Linux) that the window's insets do not report until it is shown.
 */
class StoredFunctionPickerDialogLayoutTest {

	private static final String CHECKBOX_TEXT = "Match against current program pseudo-C";
	private static final String DATABASE_TEXT =
		"/Users/example/projects/ebsim-demo/databases/ebsim_db";
	/** A typical Windows frame border width; macOS frames have no side insets. */
	private static final int SIDE_INSET = 8;
	private static final int WIDTH_STEP = 16;

	@Test
	void allControlsVisibleAtDefaultSize() throws Exception {
		withDialog(StoredFunctionPickerDialogLayoutTest::assertControlsVisible);
	}

	@Test
	void allControlsVisibleAtMinimumSize() throws Exception {
		Dimension minimum = measureSizes(DATABASE_TEXT, dialog -> {})[1];
		assertTrue(minimum.width > 0 && minimum.height > 0, "minimum size is set");
		withDialog(DATABASE_TEXT, dialog -> {}, minimum, dialog -> {
			assertEquals(minimum.width, dialog.getMinimumSize().width,
				"independent fixtures agree on the minimum width");
			assertControlsVisible(dialog);
		});
	}

	@Test
	void allControlsVisibleAtEveryWidthWithSideInsets() throws Exception {
		assertControlsVisibleFromMinimumToDefaultWidth(DATABASE_TEXT,
			StoredFunctionPickerDialogLayoutTest::simulateFrameSideInsets);
	}

	@Test
	void longDatabasePathWrapsWithoutHidingControlsAtAnyWidth() throws Exception {
		String longPath = "/Users/example/projects/" + "a-rather-long-folder-name/".repeat(8) +
			"ebsim_db";
		assertControlsVisibleFromMinimumToDefaultWidth(longPath, dialog -> {});
	}

	@Test
	void minimumSizeFollowsControlSizeChanges() throws Exception {
		Consumer<StoredFunctionPickerDialog> widenFilter = dialog -> {
			JTextField filterField = findFilterField(dialog.getContentPane());
			filterField.setColumns(filterField.getColumns() * 2);
			filterField.revalidate();
		};
		Dimension[] measured = new Dimension[1];
		withDialog(dialog -> {
			int before = dialog.getMinimumSize().width;
			widenFilter.accept(dialog);
			dialog.validate();
			measured[0] = dialog.getMinimumSize();
			assertTrue(measured[0].width > before, "minimum width grows with the filter field");
		});
		Dimension minimum = measureSizes(DATABASE_TEXT, widenFilter)[1];
		assertEquals(measured[0].width, minimum.width,
			"changed control minimum agrees with a settled independent fixture");
		withDialog(DATABASE_TEXT, widenFilter, minimum, dialog -> {
			assertEquals(minimum.width, dialog.getMinimumSize().width,
				"independent fixtures agree after widening the filter field");
			assertControlsVisible(dialog, "after widening the filter field");
		});
	}

	@Test
	void minimumSizeIsCappedAtTheScreen() throws Exception {
		// Start at screen size so raising the minimum cannot require a new peer width.
		withDialog(DATABASE_TEXT,
			dialog -> dialog.setSize(dialog.getGraphicsConfiguration().getBounds().getSize()),
			null, dialog -> {
			JTextField filterField = findFilterField(dialog.getContentPane());
			filterField.setColumns(5000);
			filterField.revalidate();
			dialog.validate();
			Rectangle screen = dialog.getGraphicsConfiguration().getBounds();
			Dimension minimum = dialog.getMinimumSize();
			assertTrue(minimum.width <= screen.width,
				"minimum width " + minimum.width + " fits the screen width " + screen.width);
			assertTrue(minimum.height <= screen.height,
				"minimum height " + minimum.height + " fits the screen height " + screen.height);
		});
	}

	/** Measures the peer-aware minimum independently of every sampled native window. */
	private static Dimension[] measureSizes(String databaseText,
			Consumer<StoredFunctionPickerDialog> configure) throws Exception {
		Dimension[] sizes = new Dimension[2];
		withDialog(databaseText, configure, null, dialog -> {
			sizes[0] = dialog.getSize();
			sizes[1] = dialog.getMinimumSize();
		});
		return sizes;
	}

	/** Samples the original 16-pixel steps and both endpoints, each with its own peer. */
	private static void assertControlsVisibleFromMinimumToDefaultWidth(String databaseText,
			Consumer<StoredFunctionPickerDialog> configure) throws Exception {
		Dimension[] sizes = measureSizes(databaseText, configure);
		Dimension defaultSize = sizes[0];
		Dimension minimum = sizes[1];
		assertTrue(minimum.width > 0 && minimum.width <= defaultSize.width,
			"supported minimum is within the sampled interval: " + minimum);
		for (int width = defaultSize.width; width > minimum.width; width -= WIDTH_STEP) {
			assertControlsAtWidth(databaseText, configure, new Dimension(width, minimum.height),
				minimum.width);
		}
		assertControlsAtWidth(databaseText, configure, minimum, minimum.width);
	}

	private static void assertControlsAtWidth(String databaseText,
			Consumer<StoredFunctionPickerDialog> configure, Dimension size, int minimumWidth)
			throws Exception {
		withDialog(databaseText, configure, size, dialog -> {
			assertEquals(minimumWidth, dialog.getMinimumSize().width,
				"independent fixtures agree on the minimum width");
			assertControlsVisible(dialog, "at width " + size.width);
		});
	}

	/**
	 * Gives the content pane the side insets a Windows or Linux window frame adds, before the
	 * dialog computes its minimum size. On macOS the frame has none, so without this the test
	 * could not catch a minimum width that ignores them.
	 */
	private static void simulateFrameSideInsets(StoredFunctionPickerDialog dialog) {
		((JComponent) dialog.getContentPane())
				.setBorder(BorderFactory.createEmptyBorder(0, SIDE_INSET, 0, SIDE_INSET));
	}

	/** The free-text filter field (the spinner's editor is a JTextField subclass). */
	private static JTextField findFilterField(Container container) {
		for (Component child : container.getComponents()) {
			if (child.getClass() == JTextField.class) {
				return (JTextField) child;
			}
			if (child instanceof Container nested && !(child instanceof JScrollPane)) {
				JTextField found = findFilterField(nested);
				if (found != null) {
					return found;
				}
			}
		}
		return null;
	}

	/** The JUnit thread drives settling; all Swing access and cleanup stay on the EDT. */
	private static void withDialog(DialogCheck check) throws Exception {
		withDialog(DATABASE_TEXT, dialog -> {}, null, check);
	}

	private static void withDialog(String databaseText,
			Consumer<StoredFunctionPickerDialog> configure, Dimension size, DialogCheck check)
			throws Exception {
		assumeTrue(hasDisplay(), "needs a display");
		assertFalse(SwingUtilities.isEventDispatchThread(), "the driver must yield the EDT");
		StoredFunctionPickerDialog[] fixture = new StoredFunctionPickerDialog[1];
		Dimension[] requested = new Dimension[1];
		try {
			onEdt(() -> {
				StoredFunctionPickerDialog dialog = new StoredFunctionPickerDialog(null, List.of(),
					true, "0123456789abcdef0123456789abcdef", Map.of(), databaseText, null);
				fixture[0] = dialog;
				configure.accept(dialog);
				assertFalse(dialog.isDisplayable(), "size must be chosen before native realization");
				requested[0] = size == null ? dialog.getSize() : new Dimension(size);
				dialog.setSize(requested[0]);
				dialog.addNotify();
			});
			StoredFunctionPickerDialog dialog = fixture[0];
			settle(dialog, requested[0]);
			onEdt(() -> {
				Geometry before = snapshot(dialog, requested[0], dialog.getMinimumSize());
				assertEquals(requested[0].width, before.width(), before.diagnostics());
				try {
					check.run(dialog);
				}
				catch (AssertionError failure) {
					throw new AssertionError(failure.getMessage() + "\n" + before.diagnostics(), failure);
				}
				finally {
					Geometry after = snapshot(dialog, requested[0], dialog.getMinimumSize());
					assertEquals(requested[0].width, after.width(), after.diagnostics());
				}
			});
		}
		finally {
			if (fixture[0] != null) {
				onEdt(fixture[0]::dispose);
			}
		}
	}

	private static void onEdt(Runnable action) throws Exception {
		try {
			SwingUtilities.invokeAndWait(action);
		}
		catch (InvocationTargetException e) {
			if (e.getCause() instanceof Error error) {
				throw error;
			}
			throw e;
		}
	}

	/** True when a non-headless toolkit with at least one screen is available. */
	static boolean hasDisplay() {
		try {
			return !GraphicsEnvironment.isHeadless() &&
				GraphicsEnvironment.getLocalGraphicsEnvironment().getScreenDevices().length > 0;
		}
		catch (Throwable e) {
			return false; // for example AWTError when no X server is reachable
		}
	}

	@FunctionalInterface
	private interface DialogCheck {
		void run(StoredFunctionPickerDialog dialog);
	}

	/**
	 * Waits for matching, self-consistent geometry on consecutive EDT turns. Each turn
	 * returns to the event queue so native component-resize events can be processed.
	 * There is no different-width request on this peer, nor any sleep or width repair.
	 */
	private static void settle(StoredFunctionPickerDialog dialog, Dimension requested)
			throws Exception {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		Geometry previous = null;
		Geometry[] current = new Geometry[1];
		do {
			onEdt(() -> {
				Dimension minimumBefore = dialog.getMinimumSize();
				if (dialog.getWidth() == requested.width &&
					dialog.getHeight() < minimumBefore.height) {
					dialog.setSize(requested.width, minimumBefore.height);
				}
				dialog.invalidate();
				dialog.validate();
				current[0] = snapshot(dialog, requested, minimumBefore);
			});
			if (current[0].settled() && current[0].equals(previous)) {
				return;
			}
			previous = current[0];
		}
		while (System.nanoTime() < deadline);
		throw new AssertionError("geometry did not settle within 5 seconds: " +
			current[0].diagnostics());
	}

	/** Immutable values only: failure messages never re-read a changing native window. */
	private record Geometry(int width, boolean settled, String diagnostics) {}

	private static Geometry snapshot(StoredFunctionPickerDialog dialog, Dimension requested,
			Dimension minimumBefore) {
		Dimension actual = dialog.getSize();
		Dimension minimum = dialog.getMinimumSize();
		Insets frame = dialog.getInsets();
		Rectangle root = dialog.getRootPane().getBounds();
		Rectangle content = boundsIn(dialog.getContentPane(), dialog.getRootPane());
		Insets rootInsets = dialog.getRootPane().getInsets();
		Dimension rootMinimum = dialog.getRootPane().getMinimumSize();
		boolean settled = actual.width == requested.width && actual.height >= minimum.height &&
			minimum.width > 0 && minimum.height > 0 && minimum.equals(minimumBefore) &&
			root.equals(new Rectangle(frame.left, frame.top,
				actual.width - frame.left - frame.right, actual.height - frame.top - frame.bottom)) &&
			content.equals(new Rectangle(rootInsets.left, rootInsets.top,
				root.width - rootInsets.left - rootInsets.right,
				root.height - rootInsets.top - rootInsets.bottom)) &&
			dialog.getRootPane().isValid() && dialog.getContentPane().isValid();
		List<JComponent> controls = new ArrayList<>();
		collectControls(dialog.getContentPane(), controls);
		List<String> controlGeometry = new ArrayList<>();
		for (JComponent control : controls) {
			controlGeometry.add(describe(control) + " bounds=" +
				boundsIn(control, dialog.getContentPane()) + " visible=" + control.getVisibleRect());
		}
		String diagnostics = "requestedSize=" + requested + ", actualSize=" + actual +
			", minimumBefore=" + minimumBefore + ", currentMinimum=" + minimum +
			", rootMinimum=" + rootMinimum + ", windowInsets=" + frame +
			", rootInsets=" + rootInsets + ", rootBounds=" + root + ", contentBounds=" + content +
			", controls=" + controlGeometry;
		return new Geometry(actual.width, settled, diagnostics);
	}

	private static void assertControlsVisible(StoredFunctionPickerDialog dialog) {
		assertControlsVisible(dialog, "");
	}

	private static void assertControlsVisible(StoredFunctionPickerDialog dialog, String when) {
		Container content = dialog.getContentPane();
		JTextArea databaseLabel = findDatabaseLabel(content);
		assertNotNull(databaseLabel, "Database line present");
		Rectangle databaseBounds = boundsIn(databaseLabel, content);

		List<JComponent> controls = new ArrayList<>();
		collectControls(content, controls);
		assertTrue(controls.stream()
				.anyMatch(c -> c instanceof AbstractButton button &&
					CHECKBOX_TEXT.equals(button.getText())),
			"reverse-search checkbox present");

		for (JComponent control : controls) {
			String name = describe(control) + (when.isEmpty() ? "" : " " + when);
			assertTrue(control.getWidth() > 0 && control.getHeight() > 0, name + " has a size");
			assertEquals(new Rectangle(0, 0, control.getWidth(), control.getHeight()),
				control.getVisibleRect(), name + " is not clipped");
			if (control != databaseLabel) {
				assertFalse(boundsIn(control, content).intersects(databaseBounds),
					name + " does not overlap the Database line");
			}
		}
	}

	/** Leaf controls outside the table area (labels, fields, combos, buttons, checkbox). */
	private static void collectControls(Container container, List<JComponent> controls) {
		for (Component child : container.getComponents()) {
			if (child instanceof JScrollPane) {
				continue;
			}
			if (child instanceof JComponent component && isControl(component)) {
				controls.add(component);
				continue;
			}
			if (child instanceof Container nested) {
				collectControls(nested, controls);
			}
		}
	}

	private static boolean isControl(JComponent component) {
		return component instanceof javax.swing.JLabel ||
			component instanceof javax.swing.text.JTextComponent ||
			component instanceof javax.swing.JComboBox ||
			component instanceof javax.swing.JSpinner || component instanceof AbstractButton;
	}

	private static JTextArea findDatabaseLabel(Container container) {
		for (Component child : container.getComponents()) {
			if (child instanceof JTextArea area && area.getText().startsWith("Database: ")) {
				return area;
			}
			if (child instanceof Container nested && !(child instanceof JScrollPane)) {
				JTextArea found = findDatabaseLabel(nested);
				if (found != null) {
					return found;
				}
			}
		}
		return null;
	}

	private static Rectangle boundsIn(Component component, Container ancestor) {
		return SwingUtilities.convertRectangle(component.getParent(), component.getBounds(),
			ancestor);
	}

	private static String describe(JComponent component) {
		if (component instanceof AbstractButton button) {
			return "'" + button.getText() + "'";
		}
		if (component instanceof javax.swing.JLabel label) {
			return "label '" + label.getText() + "'";
		}
		return component.getClass().getSimpleName();
	}
}
