package ghidra.features.bsim.embedding.ui;

import java.awt.*;
import java.awt.event.*;
import java.beans.PropertyChangeListener;
import java.util.ArrayList;
import java.util.List;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.Document;

/** Grows the Configure Database window to fit its current content on the EDT. */
public final class ConfigureDatabaseDialogSizer implements AutoCloseable {
	/** Geometry boundary shared by the native adapter and headless lifecycle tests. */
	interface Host {
		Component events();
		Dimension size();
		Dimension minimum();
		Dimension nonContent();
		void size(Dimension value);
		void minimum(Dimension value);
	}

	private final Host host;
	private final JPanel content;
	private final Dimension baseMinimum;
	private final List<Runnable> detach = new ArrayList<>();
	private boolean closed;
	private boolean queued;
	private boolean updating;
	private boolean dirty;

	/** Install after pack, before display, so native decoration metrics are available. */
	public static ConfigureDatabaseDialogSizer install(JDialog dialog, JPanel content) {
		return install(dialog, content, ConfigureDatabaseLayout.minimumDialogSize());
	}

	public static ConfigureDatabaseDialogSizer install(JDialog dialog, JPanel content,
			Dimension baseMinimum) {
		requireEdt();
		if (!dialog.isDisplayable() || dialog.getContentPane() != content) {
			throw new IllegalArgumentException("Install on packed dialog content");
		}
		return install(new Host() {
			public Component events() { return dialog; }
			public Dimension size() { return dialog.getSize(); }
			public Dimension minimum() { return dialog.getMinimumSize(); }
			public Dimension nonContent() {
				dialog.validate();
				// Includes decorations and root-pane borders once, excluding content borders.
				return new Dimension(dialog.getWidth() - content.getWidth(),
					dialog.getHeight() - content.getHeight());
			}
			public void size(Dimension value) { dialog.setSize(value); }
			public void minimum(Dimension value) { dialog.setMinimumSize(value); }
		}, content, baseMinimum);
	}

	static ConfigureDatabaseDialogSizer install(Host host, JPanel content) {
		return install(host, content, ConfigureDatabaseLayout.minimumDialogSize());
	}

	private static ConfigureDatabaseDialogSizer install(Host host, JPanel content,
			Dimension baseMinimum) {
		requireEdt();
		var sizer = new ConfigureDatabaseDialogSizer(host, content, baseMinimum);
		// Size synchronously before the modal window's first display.
		sizer.dirty = true;
		sizer.update();
		return sizer;
	}

	private ConfigureDatabaseDialogSizer(Host host, JPanel content, Dimension baseMinimum) {
		this.host = host;
		this.content = content;
		this.baseMinimum = new Dimension(baseMinimum);
		ComponentAdapter resized = new ComponentAdapter() {
			@Override public void componentResized(ComponentEvent e) { invalidateSize(); }
		};
		host.events().addComponentListener(resized);
		detach.add(() -> host.events().removeComponentListener(resized));
		if (host.events() instanceof Window window) {
			WindowAdapter disposed = new WindowAdapter() {
				@Override public void windowClosed(WindowEvent e) { close(); }
			};
			HierarchyListener peer = e -> {
				if ((e.getChangeFlags() & HierarchyEvent.DISPLAYABILITY_CHANGED) != 0 &&
						!window.isDisplayable()) {
					close();
				}
			};
			window.addWindowListener(disposed);
			window.addHierarchyListener(peer);
			detach.add(() -> window.removeWindowListener(disposed));
			detach.add(() -> window.removeHierarchyListener(peer));
		}
		observe(content);
	}

	private void observe(Component component) {
		PropertyChangeListener metrics = e -> {
			String name = e.getPropertyName();
			if ("font".equals(name) || "UI".equals(name) || "border".equals(name) ||
					"text".equals(name) || "preferredSize".equals(name) ||
					"visible".equals(name) || "margin".equals(name) ||
					"rows".equals(name) || "lineWrap".equals(name) ||
					"wrapStyleWord".equals(name) || "caretWidth".equals(name)) {
				invalidateSize();
			}
		};
		component.addPropertyChangeListener(metrics);
		detach.add(() -> component.removePropertyChangeListener(metrics));
		// Only the explanatory text areas affect wrapping. Never inspect key documents.
		if (component instanceof JTextArea text) {
			Document document = text.getDocument();
			DocumentListener changed = new DocumentListener() {
				public void insertUpdate(DocumentEvent e) { invalidateSize(); }
				public void removeUpdate(DocumentEvent e) { invalidateSize(); }
				public void changedUpdate(DocumentEvent e) { invalidateSize(); }
			};
			document.addDocumentListener(changed);
			detach.add(() -> document.removeDocumentListener(changed));
		}
		if (component instanceof Container container) {
			for (Component child : container.getComponents()) {
				observe(child);
			}
		}
	}

	private void invalidateSize() {
		if (closed) {
			return;
		}
		dirty = true;
		if (queued || updating) {
			return;
		}
		queued = true;
		SwingUtilities.invokeLater(() -> {
			queued = false;
			if (!closed) {
				update();
			}
		});
	}

	private void update() {
		updating = true;
		dirty = false;
		try {
			Dimension current = host.size();
			Dimension trim = host.nonContent();
			int width = Math.max(1, Math.max(baseMinimum.width, current.width) - trim.width);
			int height = Math.max(baseMinimum.height,
				ConfigureDatabaseLayout.requiredContentHeight(content, width) + trim.height);
			Dimension minimum = new Dimension(baseMinimum.width, height);
			if (!minimum.equals(host.minimum())) {
				host.minimum(minimum);
			}
			Dimension desired = new Dimension(Math.max(current.width, baseMinimum.width), Math.max(current.height, height));
			if (!desired.equals(host.size())) {
				host.size(desired);
			}
		}
		finally {
			updating = false;
			if (dirty && !closed) {
				invalidateSize();
			}
		}
	}

	@Override
	public void close() {
		requireEdt();
		if (closed) {
			return;
		}
		closed = true;
		dirty = false;
		for (Runnable remove : detach) {
			remove.run();
		}
		detach.clear();
	}

	private static void requireEdt() {
		if (!SwingUtilities.isEventDispatchThread()) {
			throw new IllegalStateException("Size dialog on the EDT");
		}
	}
}
