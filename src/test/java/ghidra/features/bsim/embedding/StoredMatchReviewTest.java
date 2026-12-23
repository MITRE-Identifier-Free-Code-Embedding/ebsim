package ghidra.features.bsim.embedding;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JTable;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.naming.SourceMatchRename;
import ghidra.features.bsim.embedding.naming.StoredFunctionReciprocity;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.symbol.SourceType;

class StoredMatchReviewTest {
	@Test
	void startsWithNoRenamesSelectedAndAppliesOnlyCheckedRows() {
		SourceMatchRename first = rename("first", 0x1000);
		SourceMatchRename second = rename("second", 0x2000);
		var model = new EmbeddingBSimPlugin.SourceMatchRenameTableModel(List.of(first, second));

		assertTrue(model.selectedRenames().isEmpty());
		model.setValueAt(true, 1, 0);
		assertEquals(1, model.selectedRenames().size());
		assertSame(second, model.selectedRenames().get(0));
		model.clearSelection();
		assertTrue(model.selectedRenames().isEmpty());
	}

	@Test
	void targetAndDefaultThunkCannotBothBeCheckedInEitherOrder() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var thunk = rename("thunk", 0x2000);
			var thunkTarget = thunk.reviewedTarget();
			var target = rename("target", 0x1000, List.of(new SourceMatchRename.AffectedThunk(
				thunkTarget.address(), thunkTarget.symbolId(), thunkTarget.oldName())));
			var model = new EmbeddingBSimPlugin.SourceMatchRenameTableModel(List.of(target, thunk));
			for (int first : List.of(0, 1)) {
				int second = 1 - first;
				model.setValueAt(true, first, 0);
				model.setValueAt(true, second, 0);
				assertEquals(List.of(true, false),
					List.of(model.getValueAt(first, 0), model.getValueAt(second, 0)),
					"Only the first row can be checked");
				assertEquals(List.of(first == 0 ? target : thunk), model.selectedRenames());
				assertTrue(model.selectionWarning().contains("The default thunk follows its target."));
				model.setValueAt(false, first, 0);
				model.setValueAt(true, second, 0);
				assertEquals(List.of(second == 0 ? target : thunk), model.selectedRenames());
				assertTrue(model.selectionWarning().isEmpty());
				model.clearSelection();
			}
		});
	}

	@Test
	void clearAllCancelsTheOpenEditorAndPublishesOneUpdate() throws Exception {
		SwingUtilities.invokeAndWait(() -> {
			var model = new EmbeddingBSimPlugin.SourceMatchRenameTableModel(List.of(
				rename("first", 0x1000), rename("second", 0x2000)));
			JTable table = new JTable(model);
			JButton apply = new JButton("Apply");
			var updates = new AtomicInteger();
			model.addTableModelListener(event -> {
				updates.incrementAndGet();
				apply.setEnabled(!model.selectedRenames().isEmpty());
			});
			model.setValueAt(true, 0, 0);
			model.setValueAt(true, 1, 0);
			assertTrue(table.editCellAt(0, 0));
			assertTrue(((JCheckBox) table.getEditorComponent()).isSelected());
			updates.set(0);
			EmbeddingBSimPlugin.clearReviewedRenames(table, model);
			assertTrue(table.editCellAt(1, 0));
			assertEquals(0, model.selectedRenames().size());
			assertFalse(apply.isEnabled());
			assertEquals(1, updates.get());
		});
	}

	private static SourceMatchRename rename(String name, long address) {
		return rename(name, address, List.of());
	}

	private static SourceMatchRename rename(String name, long address,
			List<SourceMatchRename.AffectedThunk> affected) {
		var payload = new BsimLikeFunction("0".repeat(32), "fixture", "x86", "clang", name,
			address, "int example(void) { return 42; }");
		var space = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		var target = new SourceMatchRename.ReviewedTarget(space.getAddress(address), address, name,
			SourceType.DEFAULT, affected);
		return new SourceMatchRename(null, payload, payload, 0.8,
			StoredFunctionReciprocity.Status.UNKNOWN, name + "_match", null, target);
	}
}
