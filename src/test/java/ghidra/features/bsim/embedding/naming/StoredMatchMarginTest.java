package ghidra.features.bsim.embedding.naming;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.BsimLikeSimilarityNote;

class StoredMatchMarginTest {

	private static final String BODY = "int example(int n) { int twice = n * 2; return twice + 1; }";

	@Test
	void comparesDistinctNameSourcesEvenWhenTheyHaveTheSameName() {
		var winner = note("example", 1, BODY, 0.625);
		var runner = note("example", 2, BODY, 0.59375);
		var unnamed = note("FUN_00000003", 3, BODY, 0.75);
		var match = StoredMatchNameService.marginMatch(
			List.of(unnamed, winner, winner, runner), 0.03125, 12, "");
		assertNotNull(match);
		assertSame(winner, match.winner());
		assertSame(runner, match.runnerUp());
	}

	@Test
	void refusesMissingTiedAndNonFiniteScores() {
		var winner = note("winner", 1, BODY, 0.75);
		assertNull(StoredMatchNameService.marginMatch(List.of(winner, winner), 0, 12, ""));
		for (double runnerScore : new double[] { 0.75, Double.NaN, Double.NEGATIVE_INFINITY }) {
			assertNull(StoredMatchNameService.marginMatch(
				List.of(winner, note("runner", 2, BODY, runnerScore)), 0, 12, ""));
		}
		assertNull(StoredMatchNameService.marginMatch(List.of(
			note("winner", 1, BODY, Double.POSITIVE_INFINITY), note("runner", 2, BODY, 0.5)),
			0, 12, ""));
	}

	@Test
	void measuresGapBeforeApplyingTextAndSizeFiltersToTheWinner() {
		var winner = note("chosen", 1, BODY, 0.75);
		var runner = note("runner", 2, "int x;", 0.7421875);
		var third = note("chosen_also", 3, BODY, 0.5);
		assertNull(StoredMatchNameService.marginMatch(List.of(winner, runner, third), 0.02, 12,
			"chosen"));
		assertNull(StoredMatchNameService.marginMatch(List.of(runner, third), 0.02, 12, ""));
		assertNull(StoredMatchNameService.marginMatch(List.of(winner, third), 0.02, 12,
			"chosen_also"));
	}

	private static BsimLikeSimilarityNote note(String name, long address, String body, double score) {
		var function = new BsimLikeFunction("0".repeat(32), "sample", "x86", "clang", name,
			address, body);
		return new BsimLikeSimilarityNote(function, score, score);
	}
}
