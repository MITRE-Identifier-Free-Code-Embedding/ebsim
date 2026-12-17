package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ForegroundServerJsonTest {
	@ParameterizedTest
	@ValueSource(strings = {
		"{\"data\":[{\"embedding\":[0.5,-1]}]}",
		" {\"object\":\"list\",\"data\":[{\"embedding\":[1e-3]}]}\n",
	})
	void readinessAcceptsAFiniteNumericEmbedding(String body) {
		assertTrue(ForegroundServer.validEmbedding(body.getBytes(StandardCharsets.UTF_8)));
	}

	@ParameterizedTest
	@ValueSource(strings = {
		"{data:[{embedding:[1]}]}",
		"{'data':[{'embedding':[1]}]}",
		"{\"data\":[{\"embedding\":[1]}]} // comment",
		"{\"data\":[{\"embedding\":[1]}]} trailing",
		"{\"data\":[{\"embedding\":[NaN]}]}",
		"{\"data\":[{\"embedding\":[\"1\"]}]}",
		"{\"data\":[{\"embedding\":[]}]}",
		"{\"data\":[]}",
		"[]",
		"",
	})
	void readinessRejectsLenientOrUnusableJson(String body) {
		assertFalse(ForegroundServer.validEmbedding(body.getBytes(StandardCharsets.UTF_8)));
	}
}
