package ghidra.features.bsim.embedding.naming;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.awt.FlowLayout;
import java.awt.GraphicsEnvironment;
import java.awt.Point;
import java.awt.Robot;
import java.awt.event.InputEvent;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.GhidraApplicationLayout;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.BsimLikeResponse;
import ghidra.features.bsim.embedding.core.BsimLikeSimilarityNote;
import ghidra.features.bsim.embedding.core.BsimLikeSimilarityResult;
import ghidra.features.bsim.embedding.core.EmbeddingProvider;
import ghidra.features.bsim.embedding.core.EmbeddingVector;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.features.bsim.embedding.store.StoredFunctionSearchScope;
import ghidra.features.bsim.embedding.store.StoredFunctionSearchSpec;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import ghidra.util.task.WrappingTaskMonitor;

class ReviewedRenameProgramTest {
	private final StoredMatchNameService service = new StoredMatchNameService();
	private ProgramDB program;
	private Function target;
	private Function other;
	private Function thunk;

	@BeforeAll
	static void initializeGhidra() throws Exception {
		if (!Application.isInitialized()) {
			String install = System.getenv("GHIDRA_INSTALL_DIR");
			var layout = install == null ? new GhidraApplicationLayout() :
				new GhidraApplicationLayout(new File(install));
			boolean headless = Boolean.parseBoolean(System.getProperty("java.awt.headless", "true"));
			var configuration = new ApplicationConfiguration() {
				@Override
				public boolean isHeadless() {
					return headless;
				}
			};
			configuration.setInitializeLogging(false);
			Application.initializeApplication(layout, configuration);
		}
	}

	@BeforeEach
	void createProgram() throws Exception {
		var language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("x86:LE:64:default"));
		program = new ProgramDB("reviewed-rename", language, language.getDefaultCompilerSpec(), this);
		program.withTransaction("Create fixture", () -> {
			var namespace = program.getSymbolTable().createNameSpace(program.getGlobalNamespace(),
				"Local", SourceType.USER_DEFINED);
			var functions = program.getFunctionManager();
			target = functions.createFunction("target", namespace, address(0x1000),
				new AddressSet(address(0x1000)), SourceType.USER_DEFINED);
			other = functions.createFunction("other", namespace, address(0x1100),
				new AddressSet(address(0x1100)), SourceType.USER_DEFINED);
			thunk = functions.createThunkFunction(null, namespace, address(0x1200),
				new AddressSet(address(0x1200)), target, SourceType.DEFAULT);
		});
	}

	@AfterEach
	void closeProgram() {
		if (program != null) {
			program.release(this);
		}
	}

	@Test
	void legacyAllocatorChecksGlobalCollisionsForNamespacedTargets() throws Exception {
		program.withTransaction("Create global collision", () ->
			program.getFunctionManager().createFunction("global_suggestion", address(0x1400),
				new AddressSet(address(0x1400)), SourceType.USER_DEFINED));

		assertEquals("global_suggestion_1000", SourceMatchNameUtilities.uniqueNameForFunction(
			program, target, "global_suggestion", new HashSet<>()));
	}

	@Test
	void skipsPostReviewCollisionInTheTargetsNamespace() throws Exception {
		var row = review(target, "collision");
		program.withTransaction("Create colliding symbol",
			() -> other.setName("collision", SourceType.USER_DEFINED));
		var result = service.applyRenames(program, List.of(row), TaskMonitor.DUMMY);
		assertEquals(1, result.stale());
		assertEquals(0, result.renamed());
		assertTrue(result.undoRecords().isEmpty());
		assertEquals("target", target.getName());
		assertEquals("collision", other.getName());
	}

	@Test
	void reportsInterveningEditAsStaleAndOnlyPublishesCommittedUndo() throws Exception {
		var edited = review(target, "overwrite");
		var accepted = review(other, "accepted");
		program.withTransaction("Analyst edit",
			() -> target.setName("analyst_edit", SourceType.USER_DEFINED));
		var result = service.applyRenames(program, List.of(edited, accepted), TaskMonitor.DUMMY);
		assertNull(program.getCurrentTransactionInfo());
		assertEquals(1, result.renamed());
		assertEquals(1, result.stale());
		assertEquals("analyst_edit", target.getName());
		assertEquals("accepted", other.getName());
		assertEquals(1, undo(result).restored());
		assertEquals("other", other.getName());
		assertEquals("analyst_edit", target.getName());
	}

	@Test
	void refusesAnOuterTransactionThatCanAbort() throws Exception {
		var row = review(other, "uncommitted");
		int outer = program.startTransaction("Outer transaction");
		try {
			assertThrows(IllegalStateException.class,
				() -> service.applyRenames(program, List.of(row), TaskMonitor.DUMMY));
		}
		finally {
			program.endTransaction(outer, false);
		}
		assertEquals("other", other.getName());
	}

	@Test
	void holdsTheWriterExclusionFromRevalidationThroughCommit() throws Exception {
		var row = review(other, "reviewed");
		var opening = new CountDownLatch(1);
		var entered = new CountDownLatch(1);
		var edit = new FutureTask<Void>(() -> {
			opening.countDown();
			program.withTransaction("Independent edit", () -> {
				entered.countDown();
				other.setName("later_edit", SourceType.USER_DEFINED);
			});
			return null;
		});
		var monitor = new TaskMonitorAdapter() {
			@Override
			public void setMessage(String message) {
				if (message.startsWith("Renaming other")) {
					Thread.startVirtualThread(edit);
					try {
						assertTrue(opening.await(5, TimeUnit.SECONDS));
						assertFalse(entered.await(1, TimeUnit.SECONDS),
							"Writer must wait until the reviewed batch commits");
					}
					catch (InterruptedException e) {
						Thread.currentThread().interrupt();
						fail(e);
					}
				}
			}
		};
		var result = service.applyRenames(program, List.of(row), monitor);
		edit.get(5, TimeUnit.SECONDS);
		assertEquals(1, result.renamed());
		assertEquals(1, result.undoRecords().size());
		assertEquals("other", result.undoRecords().getFirst().oldName());
		assertEquals("later_edit", other.getName());
	}

	@Test
	void foregroundCommandKeepsEdtResponsiveDuringReviewedWrite() throws Exception {
		assumeFalse(GraphicsEnvironment.isHeadless());
		var row = review(other, "reviewed");
		var paused = new CountDownLatch(1);
		var release = new CountDownLatch(1);
		var foregroundStarted = new CountDownLatch(1);
		var foregroundDone = new CountDownLatch(1);
		var heartbeat = new CountDownLatch(1);
		var commandEntered = new CountDownLatch(1);
		var commandFinished = new CountDownLatch(1);
		var commandHeartbeat = new CountDownLatch(1);
		var foregroundError = new AtomicReference<Exception>();
		var frame = new AtomicReference<JFrame>();
		var buttonPoint = new AtomicReference<Point>();
		SwingUtilities.invokeAndWait(() -> {
			var owner = new JFrame("Foreground Ghidra edit fixture");
			frame.set(owner);
			owner.setLayout(new FlowLayout(FlowLayout.LEFT));
			var edit = new JButton("Edit label");
			edit.addActionListener(event -> {
				foregroundStarted.countDown();
				try {
					program.withTransaction("Foreground edit",
						() -> other.setName("analyst_edit", SourceType.USER_DEFINED));
				}
				catch (Exception e) {
					foregroundError.set(e);
				}
				finally {
					foregroundDone.countDown();
				}
			});
			owner.add(edit);
			owner.setBounds(30, 30, 700, 500);
			owner.setVisible(true);
			var point = edit.getLocationOnScreen();
			point.translate(edit.getWidth() / 2, edit.getHeight() / 2);
			buttonPoint.set(point);
		});
		var result = new FutureTask<>(() -> StoredMatchWriteTask.run(frame.get(),
			"Applying Stored Match Names", TaskMonitor.DUMMY, monitor ->
			service.applyReviewedRenames(program, List.of(row), new WrappingTaskMonitor(monitor) {
				@Override
				public void setMessage(String message) {
					super.setMessage(message);
					if (message.startsWith("Renaming other")) {
						paused.countDown();
						try {
							assertTrue(release.await(15, TimeUnit.SECONDS));
						}
						catch (InterruptedException e) {
							Thread.currentThread().interrupt();
							throw new AssertionError(e);
						}
					}
				}
			}, () -> true)));
		try {
			var robot = new Robot();
			robot.waitForIdle();
			Thread.ofPlatform().daemon().start(result);
			assertTrue(paused.await(5, TimeUnit.SECONDS));
			// CodeBrowser transaction listeners update tool state on the EDT.
			SwingUtilities.invokeLater(program::isLocked);
			SwingUtilities.invokeLater(heartbeat::countDown);
			assertTrue(heartbeat.await(1, TimeUnit.SECONDS),
				"Querying transaction state must leave the EDT free during a write");
			SwingUtilities.invokeAndWait(() -> {});
			click(robot, buttonPoint.get());
			assertFalse(foregroundStarted.await(750, TimeUnit.MILLISECONDS),
				"The modal write defers foreground input");
			SwingUtilities.invokeLater(() -> {
				commandEntered.countDown();
				program.withTransaction("Foreground command", commandFinished::countDown);
			});
			assertTrue(commandEntered.await(5, TimeUnit.SECONDS));
			SwingUtilities.invokeLater(commandHeartbeat::countDown);
			assertTrue(commandHeartbeat.await(1, TimeUnit.SECONDS),
				"The foreground transaction must leave the EDT free to run a heartbeat");
			assertEquals(1, commandFinished.getCount(), "The foreground command must wait for commit");
			assertFalse(result.isDone(), "Counts and undo cannot be published before commit");
			release.countDown();
			var committed = result.get(5, TimeUnit.SECONDS);
			assertEquals(1, committed.renamed());
			assertEquals("other", committed.undoRecords().getFirst().oldName());
			assertTrue(commandFinished.await(5, TimeUnit.SECONDS));
			SwingUtilities.invokeAndWait(() -> {});
			assertNull(program.getCurrentTransactionInfo());
			assertEquals("reviewed", other.getName());
			SwingUtilities.invokeAndWait(frame.get()::toFront);
			click(robot, buttonPoint.get());
			assertTrue(foregroundDone.await(5, TimeUnit.SECONDS));
			assertNull(foregroundError.get());
			assertEquals("analyst_edit", other.getName());
		}
		finally {
			release.countDown();
			try {
				result.get(5, TimeUnit.SECONDS);
			}
			finally {
				SwingUtilities.invokeAndWait(frame.get()::dispose);
			}
		}
	}

	private static void click(Robot robot, Point point) {
		robot.mouseMove(point.x, point.y);
		robot.mousePress(InputEvent.BUTTON1_DOWN_MASK);
		robot.mouseRelease(InputEvent.BUTTON1_DOWN_MASK);
	}

	@Test
	void listsDefaultThunksAndRejectsNewUnreviewedDependencies() throws Exception {
		var row = review(target, "destination");
		assertEquals(List.of(new SourceMatchRename.AffectedThunk(thunk.getEntryPoint(),
			thunk.getSymbol().getID(), thunk.getName())), row.reviewedTarget().affectedThunks());
		program.withTransaction("Attach a new thunk", () ->
			program.getFunctionManager().createThunkFunction(null, program.getGlobalNamespace(),
				address(0x1300), new AddressSet(address(0x1300)), target, SourceType.DEFAULT));
		var result = service.applyRenames(program, List.of(row), TaskMonitor.DUMMY);
		assertEquals(1, result.stale());
		assertEquals(0, result.renamed());
		assertEquals("target", target.getName());
	}

	@Test
	void undoRestoresDynamicDefaultThunkAndPreservesLaterCommentEdits() throws Exception {
		Address entry = thunk.getEntryPoint();
		program.withTransaction("Original comment", () ->
			program.getListing().setComment(entry, CommentType.PLATE, "original"));
		var result = service.applyRenames(program, List.of(review(thunk, "explicit_thunk")),
			TaskMonitor.DUMMY);
		assertEquals(1, result.renamed());
		String withProvenance = program.getListing().getComment(CommentType.PLATE, entry);
		program.withTransaction("Comment edit", () -> program.getListing().setComment(entry,
			CommentType.PLATE, withProvenance.replace("original", "revised by analyst")));
		assertEquals(1, undo(result).restored());
		assertEquals(SourceType.DEFAULT, thunk.getSymbol().getSource());
		assertEquals("revised by analyst", program.getListing().getComment(CommentType.PLATE, entry));
		program.withTransaction("Rename target again",
			() -> target.setName("new_target", SourceType.USER_DEFINED));
		assertEquals("new_target", thunk.getName());
	}

	@Test
	void exactRunnerUpBlocksAProposalThatIncompleteNeighborsWouldAdmit(@TempDir Path dir)
			throws Exception {
		var config = new EmbeddingDatabaseConfig(dir, "http://localhost:49286", 2);
		LocalEmbeddingBsimStore.create(config);
		var store = LocalEmbeddingBsimStore.open(config);
		var query = candidate("0", target.getName(), target.getEntryPoint().getOffset());
		var winner = candidate("1", "winner", 1);
		var close = candidate("2", "close", 2);
		var far = candidate("3", "far", 3);
		EmbeddingProvider provider = (fn, purpose) -> new EmbeddingVector(switch (fn.functionName()) {
			case "close" -> new float[] { 0.99f, 0.141067f };
			case "far" -> new float[] { 0, 1 };
			default -> new float[] { 1, 0 };
		});
		store.addFunctions(List.of(winner, close, far), provider);
		var scope = StoredFunctionSearchScope.currentProgramPseudoC(query.executableMd5());
		var options = new SourceMatchNameOptions(0, 0, 0, "", MutualTopFilter.ALL,
			SourceMatchSourceMode.ALL_NAME_SOURCES, true, 0.02);
		var exact = service.queryRenameCandidates(store, List.of(query), provider, 50,
			StoredFunctionSearchSpec.nameSources(), options, TaskMonitor.DUMMY);
		assertEquals(List.of("winner", "close"), exact.result().getFirst().notes().stream()
				.map(note -> note.function().functionName()).toList());
		assertTrue(service.buildSourceMatchRenames(program, List.of(target), exact, scope, null,
			options, TaskMonitor.DUMMY).isEmpty());

		// Model an incomplete approximate shortlist by withholding the near neighbor.
		var incomplete = new BsimLikeResponse(1, 2, 2,
			List.of(new BsimLikeSimilarityResult(query, 2,
				List.of(exact.result().getFirst().notes().getFirst(),
					new BsimLikeSimilarityNote(far, 0.5, 0.5)))));
		assertEquals(1, service.buildSourceMatchRenames(program, List.of(target), incomplete,
			scope, null, options, TaskMonitor.DUMMY).size());
	}

	@Test
	void exactMarginFindsDistinctRunnerUpBeyondTheRealTopK(@TempDir Path dir)
			throws Exception {
		var config = new EmbeddingDatabaseConfig(dir, "http://localhost:49286", 2);
		LocalEmbeddingBsimStore.create(config);
		var store = LocalEmbeddingBsimStore.open(config);
		var query = candidate("0", target.getName(), target.getEntryPoint().getOffset());
		var close = candidate("2", "close", 2);
		var corpus = new ArrayList<BsimLikeFunction>();
		for (int i = 0; i < 512; i++) {
			// Distinct stored records at the same executable address represent one authority.
			corpus.add(candidate("1", "winner_" + i, 1));
		}
		corpus.add(candidate("3", "far", 3));
		corpus.add(close);
		EmbeddingProvider provider = (fn, purpose) -> new EmbeddingVector(switch (fn.functionName()) {
			case "close" -> new float[] { 0.99f, 0.141067f };
			case "far" -> new float[] { 0, 1 };
			default -> new float[] { 1, 0 };
		});
		store.addFunctions(corpus, provider);
		var spec = StoredFunctionSearchSpec.nameSources();
		var capped = store.query(List.of(query), provider, 50, spec, TaskMonitor.DUMMY);
		var shortlist = capped.result().getFirst().notes();
		assertEquals(50, shortlist.size());
		assertTrue(shortlist.stream().allMatch(note ->
			note.function().sameStoredFunctionIdentity(corpus.getFirst())));

		var options = new SourceMatchNameOptions(0, 0, 0, "", MutualTopFilter.ALL,
			SourceMatchSourceMode.ALL_NAME_SOURCES, true, 0.02);
		var exact = service.queryRenameCandidates(store, List.of(query), provider, 50, spec,
			options, TaskMonitor.DUMMY);
		var notes = exact.result().getFirst().notes();
		assertEquals(2, notes.size());
		assertTrue(notes.getFirst().function().sameStoredFunctionIdentity(corpus.getFirst()));
		assertEquals(close, notes.getLast().function());
		var scope = StoredFunctionSearchScope.currentProgramPseudoC(query.executableMd5());
		assertTrue(service.buildSourceMatchRenames(program, List.of(target), exact, scope, null,
			options, TaskMonitor.DUMMY).isEmpty());
	}

	@Test
	void rejectedMutualWinnerDoesNotPromoteItsRunnerUp(@TempDir Path dir) throws Exception {
		var config = new EmbeddingDatabaseConfig(dir, "http://localhost:49286", 2);
		LocalEmbeddingBsimStore.create(config);
		var store = LocalEmbeddingBsimStore.open(config);
		var query = candidate("0", target.getName(), target.getEntryPoint().getOffset());
		var otherQuery = candidate("0", "other_query", 0x2000);
		var winner = candidate("1", "winner", 1);
		var runner = candidate("2", "runner", 2);
		var distant = candidate("3", "distant", 3);
		EmbeddingProvider provider = (fn, purpose) -> new EmbeddingVector(switch (fn.functionName()) {
			case "winner", "other_query" -> new float[] { 1, 0 };
			case "distant" -> new float[] { 0, -1 };
			default -> new float[] { 0.93f, 0.36756f };
		});
		store.addFunctions(List.of(query, otherQuery, winner, runner, distant), provider);
		var scope = StoredFunctionSearchScope.currentProgramPseudoC(query.executableMd5());
		// Supply fixed forward scores to isolate the reciprocity decision.
		var response = new BsimLikeResponse(1, 3, 3,
			List.of(new BsimLikeSimilarityResult(query, 3,
				List.of(new BsimLikeSimilarityNote(winner, 0.99, 0.99),
					new BsimLikeSimilarityNote(runner, 0.96, 0.96),
					new BsimLikeSimilarityNote(distant, 0.5, 0.5)))));
		try (var resolver = store.createTopMatchResolver(TaskMonitor.DUMMY)) {
			assertEquals(otherQuery, resolver.resolve(winner, scope).topMatch());
			assertEquals(query, resolver.resolve(runner, scope).topMatch());
			var options = new SourceMatchNameOptions(0, 0, 0, "", MutualTopFilter.MUTUAL_ONLY,
				SourceMatchSourceMode.ALL_NAME_SOURCES, true, 0.02);
			assertTrue(service.buildSourceMatchRenames(program, List.of(target), response, scope,
				resolver, options, TaskMonitor.DUMMY).isEmpty());
		}
	}

	private static BsimLikeFunction candidate(String md5Digit, String name, long address) {
		return new BsimLikeFunction(md5Digit.repeat(32), "fixture", "x86", "clang", name,
			address, "int example(void) { return 42; }");
	}

	private UndoApplyResult undo(RenameApplyResult result) throws Exception {
		return service.undoRenames(program, new SourceMatchUndoBatch(program, result.undoRecords()),
			TaskMonitor.DUMMY);
	}

	private Address address(long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private static SourceMatchRename review(Function function, String newName) {
		var payload = new BsimLikeFunction("0".repeat(32), "fixture", "x86", "clang",
			function.getName(), function.getEntryPoint().getOffset(),
			"int example(void) { return 42; }");
		return new SourceMatchRename(function, payload, payload, 0.9,
			StoredFunctionReciprocity.Status.UNKNOWN, newName).forReview(true);
	}
}
