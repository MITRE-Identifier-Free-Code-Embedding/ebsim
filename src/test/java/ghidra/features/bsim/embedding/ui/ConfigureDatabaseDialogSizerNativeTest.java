package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.*;
import java.time.Duration;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import javax.swing.*;

import org.junit.jupiter.api.Test;

/** Run with a native display (CI uses xvfb), separately from local headless selections. */
class ConfigureDatabaseDialogSizerNativeTest {
	private static final Duration GEOMETRY_TIMEOUT = Duration.ofSeconds(5);
	private static final Duration STABLE_GEOMETRY = Duration.ofMillis(100);

	/**
	 * Observe passing geometry over an interval, yielding to the EDT for each sample.
	 * This is bounded convergence observation, not acknowledgement of every native request.
	 * Only this observation loop is shared with headless harness tests; it creates no peer.
	 */
	static void awaitGeometry(Duration timeout, Runnable assertions) throws Exception {
		assertFalse(SwingUtilities.isEventDispatchThread(), "Drive convergence outside the EDT");
		long deadline = System.nanoTime() + timeout.toNanos();
		long matchingSince = -1;
		AssertionError lastFailure = new AssertionError("No EDT geometry sample completed");
		while (System.nanoTime() < deadline) {
			FutureTask<Void> sample = new FutureTask<>(() -> {
				assertions.run();
				return null;
			});
			SwingUtilities.invokeLater(sample);
			try {
				sample.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
				long now = System.nanoTime();
				if (matchingSince == -1) {
					matchingSince = now;
				}
				if (now < deadline && now - matchingSince >= STABLE_GEOMETRY.toNanos()) {
					return;
				}
			}
			catch (ExecutionException e) {
				if (!(e.getCause() instanceof AssertionError failure)) {
					throw e;
				}
				lastFailure = failure;
				matchingSince = -1;
			}
			catch (TimeoutException e) {
				sample.cancel(false);
				break;
			}
		}
		throw new AssertionError("Native geometry did not converge within " + timeout +
			" (required matching interval " + STABLE_GEOMETRY + ")", lastFailure);
	}

	@Test
	void freshPeersFitEachTargetWidthAndFont() throws Exception {
		assertFalse(GraphicsEnvironment.isHeadless(), "Native adapter test requires a display, run under xvfb");
		for (int font : new int[] { 0, 16, 20 }) {
			for (int width : new int[] { 760, 660 }) {
				NativeFixture[] ref = new NativeFixture[1];
				try {
					ConfigureDatabaseDialogSizerTest.edt(() -> {
						ref[0] = new NativeFixture(width);
						if (font != 0) {
							ConfigureDatabaseLayoutTest.fontTree(ref[0].fields.content,
								new Font(Font.DIALOG, Font.PLAIN, font));
						}
						ref[0].fields.showNote();
						ref[0].fields.serverStatus.setText("Server OK: model embedding-model, " +
							"dimension 1024\nIdentity: not checked (the server did not return " +
							"a usable response for the identity probes. Check its URL and model.)");
					});
					awaitGeometry(GEOMETRY_TIMEOUT, () -> assertFits(ref[0], width));
				}
				finally {
					ConfigureDatabaseDialogSizerTest.edt(() -> {
						if (ref[0] != null) {
							ref[0].window.dispose();
						}
					});
				}
			}
		}
	}

	@Test
	void liveTransitionsConvergeAndDisposeDetachesObservers() throws Exception {
		assertFalse(GraphicsEnvironment.isHeadless(), "Native adapter test requires a display, run under xvfb");
		NativeFixture[] ref = new NativeFixture[1];
		try {
			ConfigureDatabaseDialogSizerTest.edt(() -> ref[0] = new NativeFixture(760));
			NativeFixture f = ref[0];
			awaitGeometry(GEOMETRY_TIMEOUT, () -> assertFits(f, 760));
			// Separate from the fresh-peer matrix: these observe bounded live convergence.
			// A matching interval does not prove that every old XToolkit request was acknowledged.
			for (int font : new int[] { 16, 20 }) {
				for (int width : new int[] { 760, 660 }) {
					ConfigureDatabaseDialogSizerTest.edt(() -> {
						f.window.setSize(width, f.window.getHeight());
						ConfigureDatabaseLayoutTest.fontTree(f.fields.content,
							new Font(Font.DIALOG, Font.PLAIN, font));
						f.fields.showNote();
					});
					awaitGeometry(GEOMETRY_TIMEOUT, () -> assertFits(f, width));
				}
			}
			ConfigureDatabaseDialogSizerTest.edt(() -> f.window.setSize(980, 1300));
			awaitGeometry(GEOMETRY_TIMEOUT, () -> {
				assertFits(f, 980);
				assertEquals(new Dimension(980, 1300), f.window.getSize(), diagnostics(f));
			});
			int[] longNoteMinimum = new int[1];
			ConfigureDatabaseDialogSizerTest.edt(() -> {
				longNoteMinimum[0] = f.window.getMinimumSize().height;
				f.fields.address.setText(ConfigureDatabaseLayoutTest.CAPTURED);
				f.fields.connection.syncKeyRows();
			});
			awaitGeometry(GEOMETRY_TIMEOUT, () -> {
				assertFits(f, 980);
				assertEquals(new Dimension(980, 1300), f.window.getSize(), diagnostics(f));
				assertTrue(f.window.getMinimumSize().height < longNoteMinimum[0], diagnostics(f));
			});
			Dimension[] disposedSize = new Dimension[1];
			Dimension[] disposedMinimum = new Dimension[1];
			ConfigureDatabaseDialogSizerTest.edt(() -> {
				f.fields.showNote();
				f.window.dispose();
				f.assertObserversDetached();
				disposedSize[0] = f.window.getSize();
				disposedMinimum[0] = f.window.getMinimumSize();
			});
			awaitGeometry(GEOMETRY_TIMEOUT, () -> assertDisposed(f, disposedSize[0], disposedMinimum[0]));
			ConfigureDatabaseDialogSizerTest.edt(() -> f.fields.summary.setText("After disposal. ".repeat(300)));
			awaitGeometry(GEOMETRY_TIMEOUT, () -> assertDisposed(f, disposedSize[0], disposedMinimum[0]));
		}
		finally {
			ConfigureDatabaseDialogSizerTest.edt(() -> {
				if (ref[0] != null) {
					ref[0].window.dispose();
				}
			});
		}
	}

	@Test
	void nativeTraversalFollowsInputsThenActionsAcrossRowTransitions() throws Exception {
		assertFalse(GraphicsEnvironment.isHeadless(), "Native traversal requires a display, run under xvfb");
		NativeFixture[] ref = new NativeFixture[1];
		try {
			ConfigureDatabaseDialogSizerTest.edt(() -> {
				ref[0] = new NativeFixture(1400);
				ref[0].window.setVisible(true);
			});
			NativeFixture f = ref[0];
			for (int width : new int[] { 1400, 660, 1400 }) {
				ConfigureDatabaseDialogSizerTest.edt(() -> {
					ConfigureDatabaseLayoutTest.fontTree(f.fields.content,
						new Font(Font.DIALOG, Font.PLAIN, 20));
					f.window.setSize(width, f.window.getHeight());
				});
				awaitGeometry(GEOMETRY_TIMEOUT, () -> {
					assertFits(f, width);
					ServerConnectionPanel panel = f.fields.connection;
					Component[] order = { panel.envVarField(), panel.keyField(),
						panel.saveKeyBox(), ServerConnectionPanelLayoutTest.forget(panel) };
					FocusTraversalPolicy policy = f.window.getFocusTraversalPolicy();
					for (int i = 0; i < order.length - 1; i++) {
						assertTrue(policy.getComponentAfter(f.window, order[i]) == order[i + 1],
							"Native focus order must follow variable, password, Save key, Forget key");
					}
				});
			}
		}
		finally {
			ConfigureDatabaseDialogSizerTest.edt(() -> {
				if (ref[0] != null) {
					ref[0].window.dispose();
				}
			});
		}
	}

	private static final class NativeFixture {
		final ConfigureDatabaseLayoutTest.Fixture fields =
			new ConfigureDatabaseLayoutTest.Fixture(ConfigureDatabaseLayoutTest.CAPTURED);
		final JDialog window = new JDialog((Frame) null);
		final ConfigureDatabaseDialogSizerTest.ObserverOwnership observers;

		NativeFixture(int width) {
			window.setContentPane(fields.content);
			window.getRootPane().setBorder(BorderFactory.createEmptyBorder(2, 3, 5, 7));
			window.setMinimumSize(ConfigureDatabaseLayout.minimumDialogSize());
			// Set the target before pack realizes this fresh peer; never sweep it for matrix coverage.
			assertFalse(window.isDisplayable());
			window.setSize(width, 480);
			window.setPreferredSize(new Dimension(width, 480));
			window.pack();
			observers = new ConfigureDatabaseDialogSizerTest.ObserverOwnership(window);
			ConfigureDatabaseDialogSizer.install(window, fields.content);
			observers.installed();
		}

		void assertObserversDetached() {
			try {
				observers.assertDetached();
			}
			catch (AssertionError failure) {
				throw new AssertionError(diagnostics(this), failure);
			}
		}
	}

	private static void assertFits(NativeFixture f, int width) {
		JDialog window = f.window;
		window.validate();
		try {
			Dimension outer = window.getSize();
			assertEquals(width, outer.width);
			Insets nativeInsets = window.getInsets();
			JRootPane root = window.getRootPane();
			assertEquals(new Rectangle(nativeInsets.left, nativeInsets.top,
				outer.width - nativeInsets.left - nativeInsets.right,
				outer.height - nativeInsets.top - nativeInsets.bottom), root.getBounds(),
				"Window and root geometry must agree");
			Insets rootInsets = root.getInsets();
			assertEquals(new Rectangle(rootInsets.left, rootInsets.top,
				root.getWidth() - rootInsets.left - rootInsets.right,
				root.getHeight() - rootInsets.top - rootInsets.bottom), root.getLayeredPane().getBounds(),
				"Root and layered-pane geometry must agree");
			assertEquals(new Rectangle(0, 0, root.getLayeredPane().getWidth(),
				root.getLayeredPane().getHeight()), f.fields.content.getBounds(),
				"Layered pane and content geometry must agree");
			int trim = outer.height - f.fields.content.getHeight();
			int required = Math.max(480, ConfigureDatabaseLayout.requiredContentHeight(
				f.fields.content, f.fields.content.getWidth()) + trim);
			assertEquals(new Dimension(660, required), window.getMinimumSize());
			assertTrue(outer.height >= required);
			ConfigureDatabaseLayoutTest.assertTree(f.fields.content);
			ServerConnectionPanelLayoutTest.assertUsable(f.fields.connection);
			Component child = f.fields.content;
			while (child != window) {
				Container parent = child.getParent();
				assertNotNull(parent);
				assertTrue(new Rectangle(0, 0, parent.getWidth(), parent.getHeight()).contains(child.getBounds()));
				child = parent;
			}
			assertEquals(outer, window.getSize(), "Window changed during the geometry sample");
		}
		catch (AssertionError error) {
			throw new AssertionError(diagnostics(f), error);
		}
	}

	private static void assertDisposed(NativeFixture f, Dimension size, Dimension minimum) {
		assertFalse(f.window.isDisplayable(), diagnostics(f));
		f.assertObserversDetached();
		assertEquals(size, f.window.getSize(), diagnostics(f));
		assertEquals(minimum, f.window.getMinimumSize(), diagnostics(f));
	}

	private static String diagnostics(NativeFixture f) {
		return "LAF=" + UIManager.getLookAndFeel() + " font=" + f.fields.connection.keyNote().getFont() +
			" summaryFont=" + f.fields.summary.getFont() + " window=" + f.window.getBounds() +
			" minimum=" + f.window.getMinimumSize() + " insets=" + f.window.getInsets() +
			" rootInsets=" + f.window.getRootPane().getInsets() +
			" root=" + f.window.getRootPane().getBounds() +
			" layered=" + f.window.getLayeredPane().getBounds() +
			" content=" + f.fields.content.getBounds();
	}
}
