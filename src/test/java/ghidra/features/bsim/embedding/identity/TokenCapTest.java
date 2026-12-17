package ghidra.features.bsim.embedding.identity;

import static ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.inputs;
import static ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.isTokenPrompt;
import static ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.tokenIds;
import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.IntStream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;

import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer.Reply;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.util.DefaultErrorLogger;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;

/**
 * Every input reaches the server within the token cap. An input that may be over the cap (more
 * UTF-8 bytes than the cap leaves room for) is tokenized first and, if over, cut and sent as token
 * ids, whatever the server's context; an input the server still rejects as too long is cut then.
 * When the server cannot tokenize usably, the text is cut by characters. Every cut is counted. The
 * fake server counts one code point as one token and uses {@code -1} as its end-of-text token.
 */
class TokenCapTest {

	private static final AtomicLong NEXT_ADDRESS = new AtomicLong(0x1000);
	private static final int CAP = InputRule.DEFAULT_MAX_TOKENS;

	private final List<String> infoLog = Collections.synchronizedList(new ArrayList<>());
	private final List<String> warnLog = Collections.synchronizedList(new ArrayList<>());

	@BeforeEach
	void captureLog() {
		Msg.setErrorLogger(new CapturingLogger(infoLog, warnLog));
	}

	@AfterEach
	void restoreLog() {
		Msg.setErrorLogger(new DefaultErrorLogger());
	}

	@Test
	void cutKeepsLeadingAndTrailingSpecials() {
		List<Integer> plain = IntStream.range(0, 40_000).boxed().toList();
		List<Integer> withSpecial = new ArrayList<>(plain);
		withSpecial.add(-1);
		List<Integer> cut = ModelServerEmbeddingProvider.cutTokens(withSpecial, plain, CAP);
		assertEquals(CAP, cut.size());
		assertEquals(plain.subList(0, CAP - 1), cut.subList(0, CAP - 1));
		assertEquals(-1, cut.get(CAP - 1));

		List<Integer> bothEnds = new ArrayList<>();
		bothEnds.add(-2);
		bothEnds.addAll(plain);
		bothEnds.add(-1);
		List<Integer> cutBoth = ModelServerEmbeddingProvider.cutTokens(bothEnds, plain, CAP);
		assertEquals(CAP, cutBoth.size());
		assertEquals(-2, cutBoth.get(0));
		assertEquals(plain.subList(0, CAP - 2), cutBoth.subList(1, CAP - 1));
		assertEquals(-1, cutBoth.get(CAP - 1));
	}

	@Test
	void cutLeavesAnInputWithinTheCapUnchanged() {
		List<Integer> plain = List.of(5, 6, 7);
		List<Integer> withSpecial = List.of(5, 6, 7, -1);
		assertEquals(withSpecial, ModelServerEmbeddingProvider.cutTokens(withSpecial, plain, 4));
		assertEquals(List.of(5, 6, -1),
			ModelServerEmbeddingProvider.cutTokens(withSpecial, plain, 3));
	}

	@Test
	void cutRefusesTokenizeAnswersThatDisagree() {
		assertThrows(IllegalArgumentException.class,
			() -> ModelServerEmbeddingProvider.cutTokens(List.of(1, 2, 3, -1), List.of(9, 9),
				3));
		assertThrows(IllegalArgumentException.class,
			() -> ModelServerEmbeddingProvider.cutTokens(List.of(-2, 1, 2, -1), List.of(1, 2),
				2));
	}

	@Test
	void overLongInputIsCutBeforeSendingAndCounted() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(CAP);
			server.tokenizeEndpoint(true);
			server.vectorFor(text -> switch (text) {
				case "a" -> new float[] { 1, 0, 0, 0 };
				case "c" -> new float[] { 0, 0, 1, 0 };
				default -> new float[] { 0, 1, 0, 0 };
			});
			var provider = provider(server);
			assertEquals(0, provider.cutInputCount());

			List<EmbeddingVector> vectors = provider.embedAll(
				List.of(fn("a"), fn("b".repeat(40_000)), fn("c")), EmbeddingPurpose.INGEST);

			assertEquals(3, vectors.size());
			assertEquals(1f, vectors.get(0).copyValues()[0]);
			assertEquals(1f, vectors.get(1).copyValues()[1]);
			assertEquals(1f, vectors.get(2).copyValues()[2]);
			List<JsonObject> requests = server.embeddingRequests();
			assertEquals(3, requests.size(), "a, the cut input, c: nothing rejected");
			assertEquals(List.of("a"), inputs(requests.get(0)));
			assertEquals(List.of("c"), inputs(requests.get(2)));
			JsonObject sent = requests.get(1);
			List<Integer> ids = tokenIds(sent);
			assertEquals(CAP, ids.size());
			assertEquals(-1, ids.get(CAP - 1));
			assertTrue(ids.subList(0, CAP - 1).stream().allMatch(id -> id == 'b'));
			assertEquals("m", sent.get("model").getAsString());
			assertEquals(-1, sent.get("truncate_prompt_tokens").getAsInt());
			assertEquals(1, provider.cutInputCount());
		}
	}

	@Test
	void aServerWithALargerContextStillGetsTheInputCutAndCounted() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(65_536);
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			provider.embedAll(List.of(fn("b".repeat(40_000))), EmbeddingPurpose.INGEST);
			List<JsonObject> requests = server.embeddingRequests();
			assertEquals(1, requests.size());
			assertEquals(CAP, tokenIds(requests.get(0)).size());
			assertEquals(1, provider.cutInputCount());
		}
	}

	@Test
	void aShortInputMakesNoTokenizeCall() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			String text = letters(20_000);
			provider.embedAll(List.of(fn(text)), EmbeddingPurpose.INGEST);
			assertEquals(List.of(), server.tokenizeRequests());
			assertEquals(List.of(text), inputs(server.embeddingRequests().get(0)));
			assertEquals(0, provider.cutInputCount());
		}
	}

	@Test
	void onlyTextsWithRoomForMoreTokensThanTheCapAreTokenized() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			// A token covers at least one UTF-8 byte; two tokens are kept for special tokens.
			provider.embedAll(List.of(fn(letters(CAP - 2)), fn("é".repeat(16_000))),
				EmbeddingPurpose.INGEST);
			assertEquals(0, server.tokenizeRequests().size());
			provider.embedAll(List.of(fn(letters(CAP - 1))), EmbeddingPurpose.INGEST);
			assertEquals(2, server.tokenizeRequests().size(), "with and without specials");
			provider.embedAll(List.of(fn("€".repeat(11_000))), EmbeddingPurpose.INGEST);
			assertEquals(4, server.tokenizeRequests().size(), "33000 bytes in 11000 characters");
			assertEquals(0, provider.cutInputCount(), "all within the cap: sent as they are");
			assertFalse(server.embeddingRequests().stream().anyMatch(r -> isTokenPrompt(r)));
		}
	}

	@Test
	void vllmTokenizeIsUnderstood() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(65_536);
			server.tokenizeEndpoint(true);
			server.vllmTokenize(true);
			var provider = provider(server);
			provider.embedAll(List.of(fn("b".repeat(40_000)), fn("c".repeat(40_000))),
				EmbeddingPurpose.INGEST);
			List<Integer> ids = tokenIds(server.embeddingRequests().get(0));
			assertEquals(CAP, ids.size());
			assertEquals(-1, ids.get(CAP - 1));
			assertEquals(2, provider.cutInputCount());
			List<JsonObject> tokenize = server.tokenizeRequests();
			// llama.cpp's body first (refused), then vLLM's, remembered for every later call.
			assertEquals(3 + 2, tokenize.size(), tokenize.toString());
			assertTrue(tokenize.get(0).has("content"));
			for (JsonObject body : tokenize.subList(1, tokenize.size())) {
				assertEquals("m", body.get("model").getAsString());
				assertEquals(40_000, body.get("prompt").getAsString().length());
			}
			tokenize.forEach(TokenCapTest::assertTextSentOnce);
		}
	}

	@Test
	void llamaCppTokenizeGetsItsOwnBodyWithTheTextOnce() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			provider.embedAll(List.of(fn("b".repeat(40_000)), fn("c".repeat(40_000))),
				EmbeddingPurpose.INGEST);
			List<JsonObject> tokenize = server.tokenizeRequests();
			assertEquals(4, tokenize.size(), "with and without specials, per input");
			for (JsonObject body : tokenize) {
				assertTrue(body.has("content") && body.has("add_special"), body.toString());
				assertEquals("m", body.get("model").getAsString(), "for a model-routing proxy");
				assertTextSentOnce(body);
			}
			assertEquals(2, provider.cutInputCount());
		}
	}

	@Test
	void aRefusedTokenizeIsAskedOnlyOnce() throws Exception {
		for (int status : new int[] { 401, 403, 404 }) {
			try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
				server.tokenizeEndpoint(true);
				server.tokenizeReply(request -> new Reply(status, "{\"error\":\"no\"}"));
				var provider = provider(server);
				provider.embedAll(List.of(fn(letters(40_000)), fn(letters(40_001))),
					EmbeddingPurpose.INGEST);
				assertEquals(1, server.tokenizeRequests().size(), "status " + status);
				assertEquals(2, provider.cutInputCount());
				assertEquals(1, warnLog.size(), warnLog.toString());
				assertTrue(warnLog.get(0).contains("HTTP " + status), warnLog.get(0));
				warnLog.clear();
			}
		}
	}

	@Test
	void aBodyNeitherDialectAcceptsIsNotTriedAgain() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			server.tokenizeReply(request -> new Reply(422, "{\"detail\":\"bad\"}"));
			var provider = provider(server);
			provider.embedAll(List.of(fn(letters(40_000)), fn(letters(40_001))),
				EmbeddingPurpose.INGEST);
			assertEquals(2, server.tokenizeRequests().size(), "llama.cpp's, then vLLM's");
			assertEquals(2, provider.cutInputCount());
			assertEquals(1, warnLog.size(), warnLog.toString());
			assertTrue(warnLog.get(0).contains("HTTP 422"), warnLog.get(0));

			// Another provider (a new session) asks again.
			provider(server).embedAll(List.of(fn(letters(40_000))), EmbeddingPurpose.INGEST);
			assertEquals(4, server.tokenizeRequests().size());
		}
	}

	@Test
	void aRejectedInputThatWasTokenizedIsNotTokenizedAgain() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(32_000);
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			IllegalStateException failure = assertThrows(IllegalStateException.class,
				() -> provider.embedAll(List.of(fn(letters(CAP - 1))), EmbeddingPurpose.INGEST));
			assertTrue(failure.getCause().getMessage().contains("context"),
				failure.getCause().getMessage());
			assertEquals(2, server.tokenizeRequests().size());
			assertEquals(1, server.embeddingRequests().size());
		}
	}

	@Test
	void aTokenizeClientErrorFallsBackToACharacterCut() throws Exception {
		for (int status : new int[] { 400, 401, 403, 422 }) {
			try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
				server.tooLongAbove(CAP);
				server.tokenizeEndpoint(true);
				server.tokenizeReply(request -> new Reply(status, "{\"error\":\"no\"}"));
				var provider = provider(server);
				assertCharacterCut(server, provider, letters(40_000));
			}
		}
	}

	@Test
	void anEmptyTokenizeAnswerFallsBackToACharacterCut() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(CAP);
			server.tokenizeEndpoint(true);
			server.tokenizeReply(request -> new Reply(200, "{\"tokens\":[]}"));
			assertCharacterCut(server, provider(server), letters(40_000));
		}
	}

	@Test
	void anUnreadableTokenizeAnswerFallsBackToACharacterCut() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(CAP);
			server.tokenizeEndpoint(true);
			server.tokenizeReply(request -> new Reply(200, "<html>proxy</html>"));
			assertCharacterCut(server, provider(server), letters(40_000));
		}
	}

	@Test
	void tokenizeAnswersThatDisagreeFallBackToACharacterCut() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(CAP);
			server.tokenizeEndpoint(true);
			server.tokenizeReply(request -> request.get("add_special").getAsBoolean()
					? new Reply(200, "{\"tokens\":" + sevens(40_001) + "}")
					: new Reply(200, "{\"tokens\":[9,9]}"));
			assertCharacterCut(server, provider(server), letters(40_000));
		}
	}

	@Test
	void aTransientTokenizeFailureIsRetriedOnce() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(CAP);
			server.tokenizeEndpoint(true);
			AtomicInteger calls = new AtomicInteger();
			server.tokenizeReply(
				request -> calls.getAndIncrement() == 0 ? new Reply(503, "{}") : null);
			var provider = provider(server);
			provider.embedAll(List.of(fn("b".repeat(40_000))), EmbeddingPurpose.INGEST);
			assertEquals(3, server.tokenizeRequests().size(), "one retry, then the second call");
			assertEquals(CAP, tokenIds(server.embeddingRequests().get(0)).size());
			assertEquals(1, provider.cutInputCount());
		}
	}

	@Test
	void aFailingTokenizeSendsLongInputsAsTheyAreAndIsRemembered() throws Exception {
		for (Reply failure : new Reply[] {
			new Reply(502, "{\"error\":\"bad gateway for KEY-123 and " + letters(30) + "\"}"),
			new Reply(-1, "") }) {
			try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
				server.tooLongAbove(65_536);
				server.tokenizeEndpoint(true);
				server.tokenizeReply(request -> failure);
				var provider = provider(server);
				String first = letters(40_000);
				String second = letters(40_001);
				provider.embedAll(List.of(fn(first), fn(second)), EmbeddingPurpose.INGEST);
				assertEquals(2, server.tokenizeRequests().size(), "one retry, then remembered");
				List<JsonObject> requests = server.embeddingRequests();
				assertEquals(List.of(first), inputs(requests.get(0)), "sent as it is");
				assertEquals(List.of(second), inputs(requests.get(1)));
				assertEquals(0, provider.cutInputCount(), "nothing was cut");
				assertEquals(1, warnLog.size(), warnLog.toString());
				assertFalse(warnLog.get(0).contains("KEY-123"), warnLog.get(0));
				assertFalse(warnLog.get(0).contains(letters(30)), warnLog.get(0));
				warnLog.clear();
			}
		}
	}

	@Test
	void aFailingTokenizeLeavesTheServersRejectionToTriggerTheCut() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(CAP);
			server.tokenizeEndpoint(true);
			server.tokenizeReply(request -> new Reply(503, "{}"));
			var provider = provider(server);
			String text = letters(40_000);
			provider.embedAll(List.of(fn(text)), EmbeddingPurpose.INGEST);
			List<JsonObject> requests = server.embeddingRequests();
			assertEquals(2, requests.size(), "sent as it is, rejected, then cut");
			assertEquals(List.of(text), inputs(requests.get(0)));
			assertEquals(CAP - 2, inputs(requests.get(1)).get(0).length());
			assertEquals(2, server.tokenizeRequests().size(), "not asked again after the failure");
			assertEquals(1, provider.cutInputCount());
		}
	}

	@Test
	void oneLongInputDoesNotLowerTheBatchSizeForLaterBatches() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			// A server whose context is below the cap, without tokenize: the 200-character input
			// is not suspected before sending, so its batch is rejected and split.
			server.tooLongAbove(100);
			var provider = provider(server);
			List<BsimLikeFunction> first = shortFunctions(32);
			first.set(5, fn(letters(200)));
			assertEquals(32, provider.embedAll(first, EmbeddingPurpose.INGEST).size());
			assertEquals(1, provider.cutInputCount());
			assertEquals(1, server.tokenizeRequests().size(), "a missing /tokenize is asked once");

			int before = server.embeddingRequests().size();
			assertEquals(32,
				provider.embedAll(shortFunctions(32), EmbeddingPurpose.INGEST).size());
			List<JsonObject> requests = server.embeddingRequests();
			assertEquals(before + 1, requests.size());
			assertEquals(32, inputs(requests.get(requests.size() - 1)).size());
		}
	}

	@Test
	void withoutTokenizeTheTextIsCutToTheByteBound() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(CAP);
			var provider = provider(server);
			String trimmed = letters(40_000);

			List<EmbeddingVector> vectors = provider
					.embedAll(List.of(fn("\u00A0" + trimmed + "\u3000")), EmbeddingPurpose.INGEST);

			assertEquals(1, vectors.size());
			List<JsonObject> requests = server.embeddingRequests();
			assertEquals(1, requests.size(), "cut before sending, fits at the first try");
			String sent = inputs(requests.get(0)).get(0);
			assertTrue(trimmed.startsWith(sent), "the sent text is a prefix of the trimmed input");
			assertEquals(CAP - 2, sent.codePointCount(0, sent.length()), "CAP - 2 ASCII bytes");
			assertEquals(1, provider.cutInputCount());
		}
	}

	@Test
	void withoutTokenizeNonAsciiTextIsCutByBytesNotCharacters() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			var provider = provider(server);
			// 20000 characters but 40000 UTF-8 bytes: could be more tokens than the cap.
			String text = "\u00e9".repeat(20_000);
			provider.embedAll(List.of(fn(text)), EmbeddingPurpose.INGEST);
			String sent = inputs(server.embeddingRequests().get(0)).get(0);
			assertEquals((CAP - 2) / 2, sent.length());
			assertTrue(text.startsWith(sent));
			assertEquals(1, provider.cutInputCount());
		}
	}

	@Test
	void textThatGrowsUnderNfcIsMeasuredInItsNfcForm() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			// U+FB2C is 3 UTF-8 bytes and becomes 3 code points (6 bytes) under NFC.
			provider.embedAll(List.of(fn("\uFB2C".repeat(10_000))), EmbeddingPurpose.INGEST);
			assertEquals(2, server.tokenizeRequests().size(), "60000 NFC bytes: tokenized");
			provider.embedAll(List.of(fn("\u00e9".repeat(16_000))), EmbeddingPurpose.INGEST);
			assertEquals(2, server.tokenizeRequests().size(), "NFC-stable 32000 bytes: not");
		}
	}

	@Test
	void withoutTokenizeACharacterCutKeepsTheNfcFormWithinTheBound() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			var provider = provider(server);
			String text = "\uFB2C".repeat(20_000);
			provider.embedAll(List.of(fn(text)), EmbeddingPurpose.INGEST);
			String sent = inputs(server.embeddingRequests().get(0)).get(0);
			assertEquals((CAP - 2) / 6, sent.length(), "6 NFC bytes per character");
			assertEquals(1, provider.cutInputCount());
		}
	}

	@Test
	void anInputThatStaysTooLongFailsWithAClearError() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(10);
			var provider = provider(server);
			IllegalStateException failure = assertThrows(IllegalStateException.class,
				() -> provider.embedAll(List.of(fn("a"), fn(letters(40_000))),
					EmbeddingPurpose.INGEST));
			String message = failure.getCause().getMessage();
			assertTrue(message.contains("longer than the server accepts"), message);
			assertTrue(message.contains("40000 characters"), message);
			// "a", the first character cut, then 3 shorter cuts: at most 4 character cuts.
			assertEquals(1 + 4, server.embeddingRequests().size());
			assertEquals(0, provider.cutInputCount());
		}
	}

	@Test
	void aTokenCutThatStaysTooLongFailsWithAClearError() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(10);
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			IllegalStateException failure = assertThrows(IllegalStateException.class,
				() -> provider.embedAll(List.of(fn(letters(40_000))), EmbeddingPurpose.INGEST));
			String message = failure.getCause().getMessage();
			assertTrue(message.contains("longer than the server accepts"), message);
			assertTrue(message.contains(CAP + " tokens"), message);
			assertEquals(0, provider.cutInputCount());
		}
	}

	@Test
	void anInputWithinTheCapThatTheServerRejectsNamesTheServerContext() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(10);
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			IllegalStateException failure = assertThrows(IllegalStateException.class,
				() -> provider.embedAll(List.of(fn(letters(100))), EmbeddingPurpose.INGEST));
			String message = failure.getCause().getMessage();
			assertTrue(message.contains("101 tokens"), message);
			assertTrue(message.contains("context"), message);
			assertEquals(1, server.embeddingRequests().size(), "nothing to cut, nothing resent");
			assertEquals(0, provider.cutInputCount());
		}
	}

	@Test
	void aSmallerCapIsHonoured() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tooLongAbove(100);
			server.tokenizeEndpoint(true);
			var provider = new ModelServerEmbeddingProvider(server.address(), "m", 4,
				ServerAuth.none(), InputRule.DEFAULT.withMaxTokens(50));
			provider.embedAll(List.of(fn(letters(200))), EmbeddingPurpose.INGEST);
			List<JsonObject> requests = server.embeddingRequests();
			assertEquals(1, requests.size());
			assertEquals(50, tokenIds(requests.get(0)).size());
			assertEquals(1, provider.cutInputCount());
		}
	}

	@Test
	void inputSpecificBadRequestsSplitWithoutLoweringFutureBatchSizes() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.rejectEmptyInput(true);
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			assertThrows(IllegalStateException.class,
				() -> provider.embedAll(List.of(fn("a"), fn("\u00A0"), fn("b")),
					EmbeddingPurpose.INGEST));
			assertEquals(0, provider.cutInputCount());
			assertTrue(server.embeddingRequests().stream().noneMatch(r -> isTokenPrompt(r)));
			assertEquals(List.of(List.of("a", "", "b"), List.of("a"), List.of("", "b"), List.of("")),
				server.embeddingRequests().stream().map(FakeEmbeddingServer::inputs).toList());

			server.rejectEmptyInput(false);
			int before = server.embeddingRequests().size();
			provider.embedAll(shortFunctions(2), EmbeddingPurpose.INGEST);
			assertEquals(before + 1, server.embeddingRequests().size());
		}
	}

	@Test
	void serverErrorWithoutABatchLimitLeavesFutureBatchSizesIntact() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.embeddingsReply((key, request) -> inputs(request).size() > 1
				? new Reply(503, "service unavailable") : null);
			var provider = provider(server);
			assertEquals(2, provider.embedAll(shortFunctions(2), EmbeddingPurpose.INGEST).size());
			server.embeddingsReply(null);
			int before = server.embeddingRequests().size();
			assertEquals(2, provider.embedAll(shortFunctions(2), EmbeddingPurpose.INGEST).size());
			assertEquals(before + 1, server.embeddingRequests().size());
			assertEquals(2, inputs(server.embeddingRequests().getLast()).size());
		}
	}

	@Test
	void explicitPhysicalBatchLimitInServerErrorLowersFutureBatchSizes() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.embeddingsReply((key, request) -> inputs(request).size() > 1
				? new Reply(500, "input is too large to process. Increase the physical batch size") : null);
			var provider = provider(server);
			assertEquals(2, provider.embedAll(shortFunctions(2), EmbeddingPurpose.INGEST).size());
			server.embeddingsReply(null);
			int before = server.embeddingRequests().size();
			assertEquals(2, provider.embedAll(shortFunctions(2), EmbeddingPurpose.INGEST).size());
			assertEquals(List.of(1, 1), server.embeddingRequests().subList(before, before + 2)
				.stream().map(request -> inputs(request).size()).toList());
		}
	}

	@Test
	void payloadTooLargeLowersFutureBatchSizes() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.embeddingsReply((key, request) -> inputs(request).size() > 1
				? new Reply(413, "Request Entity Too Large") : null);
			var provider = provider(server);
			assertEquals(2, provider.embedAll(shortFunctions(2), EmbeddingPurpose.INGEST).size());
			assertEquals(List.of(2, 1, 1),
				server.embeddingRequests().stream().map(request -> inputs(request).size()).toList());
			server.embeddingsReply(null);
			assertEquals(2, provider.embedAll(shortFunctions(2), EmbeddingPurpose.INGEST).size());
			assertEquals(List.of(2, 1, 1, 1, 1),
				server.embeddingRequests().stream().map(request -> inputs(request).size()).toList());
		}
	}

	@Test
	void eachCutIsLoggedWithTheCountOnly() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.tokenizeEndpoint(true);
			var provider = provider(server);
			String secret = "SECRET" + "b".repeat(40_000);
			provider.embedAll(List.of(fn(secret), fn(secret + "c")), EmbeddingPurpose.INGEST);
			assertEquals(2, provider.cutInputCount());
			assertEquals(2, infoLog.size(), infoLog.toString());
			assertTrue(infoLog.get(1).contains("2 inputs cut so far"), infoLog.get(1));
			assertTrue(infoLog.stream().noneMatch(line -> line.contains("SECRET")));
		}
	}

	private void assertCharacterCut(FakeEmbeddingServer server,
			ModelServerEmbeddingProvider provider, String text) {
		List<EmbeddingVector> vectors =
			provider.embedAll(List.of(fn(text)), EmbeddingPurpose.INGEST);
		assertEquals(1, vectors.size());
		List<JsonObject> requests = server.embeddingRequests();
		String sent = inputs(requests.get(requests.size() - 1)).get(0);
		assertTrue(text.startsWith(sent), "a prefix of the input");
		assertEquals(CAP - 2, sent.codePointCount(0, sent.length()));
		assertEquals(1, provider.cutInputCount());
	}

	/** A tokenize body carries the text in one field only. */
	private static void assertTextSentOnce(JsonObject body) {
		assertTrue(body.has("content") != body.has("prompt"), body.keySet().toString());
	}

	private static ModelServerEmbeddingProvider provider(FakeEmbeddingServer server) {
		return new ModelServerEmbeddingProvider(server.address(), "m", 4, ServerAuth.none());
	}

	private static String sevens(int count) {
		return Collections.nCopies(count, "7").toString().replace(" ", "");
	}

	private static List<BsimLikeFunction> shortFunctions(int count) {
		List<BsimLikeFunction> functions = new ArrayList<>(count);
		for (int i = 0; i < count; i++) {
			functions.add(fn("int f" + i + "(void) { return " + i + "; }"));
		}
		return functions;
	}

	/** {@code length} letters a to z, so a prefix is distinguishable from any slice. */
	private static String letters(int length) {
		StringBuilder text = new StringBuilder(length);
		for (int i = 0; i < length; i++) {
			text.append((char) ('a' + (i * 7 + i / 26) % 26));
		}
		return text.toString();
	}

	private static BsimLikeFunction fn(String body) {
		long address = NEXT_ADDRESS.getAndIncrement();
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "sample.exe",
			"x86:LE:64", "gcc", "f_" + Long.toHexString(address), address, body);
	}

	/** Keeps every info and warn line; drops the rest, so the test output stays clean. */
	private record CapturingLogger(List<String> info, List<String> warn) implements ErrorLogger {
		@Override
		public void info(Object originator, Object message) {
			info.add(String.valueOf(message));
		}

		@Override
		public void info(Object originator, Object message, Throwable throwable) {
			info.add(String.valueOf(message));
		}

		@Override
		public void trace(Object originator, Object message) {
		}

		@Override
		public void trace(Object originator, Object message, Throwable throwable) {
		}

		@Override
		public void debug(Object originator, Object message) {
		}

		@Override
		public void debug(Object originator, Object message, Throwable throwable) {
		}

		@Override
		public void warn(Object originator, Object message) {
			warn.add(String.valueOf(message));
		}

		@Override
		public void warn(Object originator, Object message, Throwable throwable) {
			warn.add(String.valueOf(message));
		}

		@Override
		public void error(Object originator, Object message) {
		}

		@Override
		public void error(Object originator, Object message, Throwable throwable) {
		}
	}
}
