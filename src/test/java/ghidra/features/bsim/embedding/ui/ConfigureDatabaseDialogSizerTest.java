package ghidra.features.bsim.embedding.ui;

import static org.junit.jupiter.api.Assertions.*;

import java.awt.*;
import java.awt.event.*;
import java.util.Arrays;
import java.util.List;

import javax.swing.*;

import org.junit.jupiter.api.Test;

class ConfigureDatabaseDialogSizerTest {
	/** Track only observers added by installation; Swing tears down its own independently. */
	static final class ObserverOwnership {
		final Component target;
		final ComponentListener sentinel = new ComponentAdapter() {};
		final ComponentListener[] beforeComponents;
		final WindowListener[] beforeWindows;
		final HierarchyListener[] beforeHierarchy;
		List<ComponentListener> components;
		List<WindowListener> windows;
		List<HierarchyListener> hierarchy;

		ObserverOwnership(Component target) {
			this.target = target;
			target.addComponentListener(sentinel);
			beforeComponents = target.getComponentListeners();
			beforeWindows = target.getListeners(WindowListener.class);
			beforeHierarchy = target.getHierarchyListeners();
		}

		void installed() {
			components = additions(beforeComponents, target.getComponentListeners());
			windows = additions(beforeWindows, target.getListeners(WindowListener.class));
			hierarchy = additions(beforeHierarchy, target.getHierarchyListeners());
			assertEquals(1, components.size(), "Capture the controller resize observer");
			assertEquals(target instanceof Window ? 1 : 0, windows.size(), "Capture the controller window observer");
			assertEquals(target instanceof Window ? 1 : 0, hierarchy.size(), "Capture the controller displayability observer");
		}

		void assertDetached() {
			for (ComponentListener listener : components) {
				assertFalse(hasIdentity(target.getComponentListeners(), listener), "Controller resize observer must detach");
			}
			for (WindowListener listener : windows) {
				assertFalse(hasIdentity(target.getListeners(WindowListener.class), listener), "Controller window observer must detach");
			}
			for (HierarchyListener listener : hierarchy) {
				assertFalse(hasIdentity(target.getHierarchyListeners(), listener), "Controller displayability observer must detach");
			}
			assertTrue(hasIdentity(target.getComponentListeners(), sentinel), "Unrelated sentinel must remain registered");
		}

		private static <T> List<T> additions(T[] before, T[] after) {
			return Arrays.stream(after).filter(listener -> !hasIdentity(before, listener)).toList();
		}

		static boolean hasIdentity(Object[] listeners, Object target) {
			return Arrays.stream(listeners).anyMatch(listener -> listener == target);
		}
	}

	static class Host implements ConfigureDatabaseDialogSizer.Host {
		final JPanel events = new JPanel();
		Dimension size = new Dimension(760, 480);
		Dimension minimum = new Dimension(660, 480);
		Dimension trim = new Dimension(18, 47);
		int assignments;
		Runnable duringSize;
		public Component events() { return events; }
		public Dimension size() { return new Dimension(size); }
		public Dimension minimum() { return new Dimension(minimum); }
		public Dimension nonContent() { return new Dimension(trim); }
		public void size(Dimension value) {
			size = new Dimension(value);
			assignments++;
			if (duringSize != null) {
				Runnable change = duringSize;
				duringSize = null;
				change.run();
			}
			resize();
		}
		public void minimum(Dimension value) { minimum = new Dimension(value); assignments++; }
		void resize() { events.dispatchEvent(new ComponentEvent(events, ComponentEvent.COMPONENT_RESIZED)); }
	}

	static class Fixture extends ConfigureDatabaseLayoutTest.Fixture {
		final Host host = new Host();
		final int noteObservers;
		final int noteProperties;
		ConfigureDatabaseDialogSizer sizer;
		Fixture() {
			super(ConfigureDatabaseLayoutTest.CAPTURED);
			ConfigureDatabaseLayoutTest.fontTree(content, new Font(Font.DIALOG, Font.PLAIN, 16));
			noteObservers = ((javax.swing.text.AbstractDocument) connection.keyNote().getDocument()).getDocumentListeners().length;
			noteProperties = connection.keyNote().getPropertyChangeListeners().length;
			sizer = ConfigureDatabaseDialogSizer.install(host, content);
		}
		void fits() {
			int width = host.size.width - host.trim.width;
			int required = Math.max(480, ConfigureDatabaseLayout.requiredContentHeight(content, width) + host.trim.height);
			assertTrue(host.size.height >= required,
				() -> "Window must grow for all content, measuredRequired=" + required + " " + geometry());
			assertEquals(new Dimension(660, required), host.minimum,
				() -> "Minimum must match current measured requirement=" + required + " " + geometry());
			content.setSize(width, host.size.height - host.trim.height);
			ConfigureDatabaseLayoutTest.layoutTree(content);
			ConfigureDatabaseLayoutTest.layoutTree(content);
			try {
				ConfigureDatabaseLayoutTest.assertTree(content);
			}
			catch (AssertionError failure) {
				throw new AssertionError("Controller content containment: " + geometry(), failure);
			}
		}
		String geometry() {
			return "minimum=" + host.minimum + " currentOuter=" + host.size +
				" nonContent=" + host.trim + " contentBounds=" + content.getBounds() +
				" noteBounds=" + connection.keyNote().getBounds() +
				" summaryBounds=" + summary.getBounds() +
				" noteFont=" + connection.keyNote().getFont() +
				" summaryFont=" + summary.getFont() + " LAF=" + UIManager.getLookAndFeel();
		}
	}

	static void edt(Runnable action) throws Exception { SwingUtilities.invokeAndWait(action); }
	static void settle() throws Exception { for (int i = 0; i < 6; i++) edt(() -> {}); }
	Fixture fixture() throws Exception {
		Fixture[] result = new Fixture[1];
		edt(() -> result[0] = new Fixture());
		settle();
		return result[0];
	}

	@Test void growsForLongNoteWithoutChangingWidth() throws Exception {
		Fixture f = fixture();
		edt(f::showNote); settle();
		edt(() -> { assertEquals(760, f.host.size.width); f.fits(); f.sizer.close(); });
	}
	@Test void narrowingRecomputesRequiredHeight() throws Exception {
		Fixture f = fixture();
		edt(f::showNote); settle();
		int before = f.host.minimum.height;
		edt(() -> { f.host.size.width = 660; f.host.resize(); }); settle();
		edt(() -> { assertTrue(f.host.minimum.height > before); f.fits(); f.sizer.close(); });
	}
	@Test void fontChangeRecomputesRequiredHeight() throws Exception {
		Fixture f = fixture();
		edt(f::showNote); settle();
		int before = f.host.minimum.height;
		Dimension beforeMinimum = f.host.minimum();
		edt(() -> ConfigureDatabaseLayoutTest.fontTree(f.content, new Font(Font.DIALOG, Font.PLAIN, 20))); settle();
		edt(() -> {
			assertTrue(f.host.minimum.height > before,
				() -> "Font change must increase minimum height, beforeMinimum=" + beforeMinimum +
					" afterMinimum=" + f.host.minimum + " requiredOuterAfter=" +
					Math.max(480, ConfigureDatabaseLayout.requiredContentHeight(f.content,
						f.host.size.width - f.host.trim.width) + f.host.trim.height) + " " + f.geometry());
			f.fits();
			f.sizer.close();
		});
	}
	@Test void preservesLargerUserSize() throws Exception {
		Fixture f = fixture();
		edt(() -> { f.host.size = new Dimension(950, 1000); f.host.resize(); f.showNote(); }); settle();
		edt(() -> { assertEquals(new Dimension(950, 1000), f.host.size); f.fits(); f.sizer.close(); });
	}
	@Test void clearingNoteLowersMinimumWithoutShrinking() throws Exception {
		Fixture f = fixture();
		edt(f::showNote); settle();
		Dimension grown = new Dimension(f.host.size);
		int before = f.host.minimum.height;
		edt(() -> { f.address.setText(ConfigureDatabaseLayoutTest.CAPTURED); f.connection.syncKeyRows(); }); settle();
		edt(() -> { assertTrue(f.host.minimum.height < before); assertEquals(grown, f.host.size); f.fits(); f.sizer.close(); });
	}
	@Test void coalescesWithoutLosingDirtyUpdates() throws Exception {
		Fixture f = fixture();
		int before = f.host.assignments;
		edt(() -> {
			f.host.duringSize = () -> f.summary.setText("A longer footer. ".repeat(100));
			f.showNote();
			f.connection.keyNote().setFont(new Font(Font.DIALOG, Font.PLAIN, 18));
		}); settle();
		edt(() -> {
			assertNull(f.host.duringSize, "The resize callback must exercise dirty invalidation");
			assertEquals("A longer footer. ".repeat(100), f.summary.getText());
			f.fits();
			assertTrue(f.host.assignments - before <= 4, "One growth plus one dirty follow-up");
		});
		int assignments = f.host.assignments;
		settle();
		edt(() -> { assertEquals(assignments, f.host.assignments); assertTrue(assignments < 10); f.sizer.close(); });
	}
	@Test void disposeCancelsQueuedUpdates() throws Exception {
		Fixture f = fixture();
		int assignments = f.host.assignments;
		edt(() -> { f.showNote(); f.sizer.close(); f.summary.setText("after close"); f.host.resize(); }); settle();
		edt(() -> {
			assertEquals(assignments, f.host.assignments);
			assertEquals(0, f.host.events.getComponentListeners().length);
			assertEquals(f.noteObservers, ((javax.swing.text.AbstractDocument) f.connection.keyNote().getDocument()).getDocumentListeners().length);
			assertEquals(f.noteProperties, f.connection.keyNote().getPropertyChangeListeners().length);
		});
	}
	@Test void closeDetachesOwnedObserverWhileSwingNotifiersDisappearAndSentinelSurvives() throws Exception {
		edt(() -> {
			Host host = new Host();
			JComboBox<String> directory = new JComboBox<>();
			directory.setEditable(true);
			host.events.add(directory);
			host.events.add(new JComboBox<String>());
			host.events.addNotify();
			ComponentListener[] swingObservers = host.events.getComponentListeners();
			assertTrue(swingObservers.length > 0, "Exercise real Swing ancestor notification");
			ObserverOwnership ownership = new ObserverOwnership(host.events);
			ConfigureDatabaseDialogSizer sizer = ConfigureDatabaseDialogSizer.install(host, host.events);
			try {
				ownership.installed();
				host.events.removeNotify();
				assertTrue(Arrays.stream(swingObservers).anyMatch(listener ->
					!ObserverOwnership.hasIdentity(host.events.getComponentListeners(), listener)),
					"Swing must independently detach an original ancestor observer");
				sizer.close();
				ownership.assertDetached();
			}
			finally {
				sizer.close();
				if (host.events.isDisplayable()) {
					host.events.removeNotify();
				}
			}
		});
	}
	@Test void countsVaryingNonContentInsetsExactlyOnceAndTracksSummary() throws Exception {
		Fixture f = fixture();
		edt(() -> { f.host.trim = new Dimension(33, 91); f.showNote(); f.summary.setText("Full summary. ".repeat(70)); }); settle();
		edt(() -> { f.fits(); f.sizer.close(); });
	}
}
