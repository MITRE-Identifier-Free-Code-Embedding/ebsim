package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.nio.channels.UnresolvedAddressException;
import java.util.List;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.EmbeddingPurpose;
import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer;

class ServerCheckMessagesTest {

	private static final URI MODELS = URI.create("http://h:1/v1/models");
	private static final URI EMBEDDINGS = URI.create("http://h:1/v1/embeddings");

	@Test
	void discoveryAndIngestErrorsScrubCredentialsInEndpointsAndEchoedBodies() throws Exception {
		try (var server = FakeEmbeddingServer.start()) {
			String address = server.address().replace("://", "://acct:p%32@");
			server.embeddingsReply((auth, body) ->
				new FakeEmbeddingServer.Reply(400, "acct p2 p%32 kept-p2word"));
			var check = assertThrows(ServerCheckException.class,
				() -> ModelServerEmbeddingProvider.discover(address, "", ServerAuth.none()));
			assertTrue(check.explanation().contains(server.address() + "/v1/embeddings"));
			assertTrue(check.explanation().contains("*** *** *** kept-p2word"), check.explanation());
			assertFalse(check.getMessage().contains("acct"), check.getMessage());
			var provider = new ModelServerEmbeddingProvider(address, "m", 4, ServerAuth.none());
			var request = new BsimLikeFunction("0".repeat(32),
				"main", "x86", "gcc", "f", 1, "int f(void) { return 1; }");
			var failure = assertThrows(IllegalStateException.class, () -> provider.embedAll(
				List.of(request), EmbeddingPurpose.INGEST));
			String message = failure.getCause().getMessage();
			assertFalse(message.contains("acct"), message);
			assertTrue(message.contains("*** *** *** kept-p2word"), message);
		}
	}

	@Test
	void registryStyleAuthoritySurvivesWithoutCredentialsInDiagnostics() {
		URI models = URI.create("http://secret-user:secret-pass@my_host:8080/v1/models");
		URI embeddings = URI.create("http://secret-user:secret-pass@my_host:8080/v1/embeddings");
		var error = ServerCheckMessages.classify(ServerCheckException.Stage.MODELS,
			new ConnectException(), models, embeddings, null, ServerAuth.none());
		assertTrue(error.explanation().contains("my_host:8080"), error.explanation());
		assertEquals("curl 'http://my_host:8080/v1/models'", error.verifyCommands().get(0));
		assertTrue(error.verifyCommands().get(1).startsWith("curl 'http://my_host:8080/v1/embeddings'"));
		assertFalse(error.getMessage().contains("secret-"), error.getMessage());
	}

	@Test
	void genericFallbackNamesTheExceptionWhenMessageIsNull() {
		ServerCheckException e = ServerCheckMessages.classify(ServerCheckException.Stage.MODELS,
			new IllegalStateException(), MODELS, EMBEDDINGS, "m", ServerAuth.none());
		assertEquals("Model list check failed: IllegalStateException", e.explanation());
	}

	@Test
	void genericFallbackKeepsTheMessageWhenPresent() {
		ServerCheckException e = ServerCheckMessages.classify(
			ServerCheckException.Stage.EMBEDDINGS, new IllegalStateException("bad json"), MODELS,
			EMBEDDINGS, "m", ServerAuth.none());
		assertEquals("Embedding check failed: bad json", e.explanation());
	}

	private static String explain(Throwable cause) {
		return ServerCheckMessages.classify(ServerCheckException.Stage.MODELS, cause, MODELS,
			EMBEDDINGS, "m", ServerAuth.none()).explanation();
	}

	@Test
	void connectTimeoutUsesConnectTimeoutWording() {
		assertEquals("The embedding server at h:1 did not answer within 10 seconds.",
			explain(new HttpConnectTimeoutException("connect timed out")));
	}

	@Test
	void requestTimeoutUsesRequestTimeoutWording() {
		assertEquals("The embedding server at h:1 did not answer within 30 seconds.",
			explain(new HttpTimeoutException("request timed out")));
	}

	@Test
	void unresolvedHostBehindConnectExceptionReadsAsResolveFailure() {
		ConnectException ce = new ConnectException();
		ce.initCause(new UnresolvedAddressException());
		assertEquals("The host name in h:1 could not be resolved. Check the server address.",
			explain(new RuntimeException("wrapped", ce)));
	}

	@Test
	void plainConnectExceptionKeepsCouldNotConnect() {
		assertEquals(
			"Could not connect to the embedding server at h:1. Check that it is running and the address is right.",
			explain(new ConnectException("refused")));
	}

	@Test
	void noModelsWordingNeedsTheDedicatedException() {
		assertEquals("Model list check failed: proxy returned no models today",
			explain(new java.io.IOException("proxy returned no models today")));
	}

	@Test
	void curlCommandsAreShellSafe() {
		ServerCheckException e = ServerCheckMessages.classify(
			ServerCheckException.Stage.EMBEDDINGS, new IllegalStateException("x"), MODELS,
			EMBEDDINGS, "it's \"m\"", ServerAuth.none());
		assertEquals("curl 'http://h:1/v1/models'", e.verifyCommands().get(0));
		assertEquals("curl 'http://h:1/v1/embeddings' -H 'Content-Type: application/json' -d "
			+ "'{\"model\":\"it'\\''s \\\"m\\\"\",\"input\":\"int bsim_embedding_probe(void)"
			+ " { return 0; }\",\"truncate_prompt_tokens\":-1}'",
			e.verifyCommands().get(1));
	}

	@Test
	void embeddingsCurlCarriesTheProbeAsTheCheckSendsIt() {
		assertEquals("int bsim_embedding_probe(void) { return 0; }",
			ModelServerEmbeddingProvider.preparedProbe());
		ServerCheckException e = ServerCheckMessages.classify(
			ServerCheckException.Stage.EMBEDDINGS, new IllegalStateException("x"), MODELS,
			EMBEDDINGS, "m", ServerAuth.none());
		assertTrue(e.verifyCommands()
				.get(1)
				.contains(ModelServerEmbeddingProvider.buildEmbeddingRequestBody("m",
					ModelServerEmbeddingProvider.preparedProbe())),
			e.verifyCommands().get(1));
	}

	@Test
	void modelsStageCurlUsesAMarkedModelPlaceholder() {
		ServerCheckException e = ServerCheckMessages.classify(ServerCheckException.Stage.MODELS,
			new IllegalStateException("x"), MODELS, EMBEDDINGS, null, ServerAuth.none());
		String second = e.verifyCommands().get(1);
		assertTrue(second.contains("\"model\":\"<model-id>\""), second);
		assertFalse(second.contains("bsim-code-embed"), second);
	}

	@Test
	void htmlAfterByteOrderMarkIsCleaned() {
		assertEquals("Oops: broken", ServerCheckMessages.cleanBody(
			"\uFEFF<!DOCTYPE html><html><head><title>Oops</title></head>"
				+ "<body><p>broken</p></body></html>"));
	}

	@Test
	void htmlAfterXmlPrologIsCleaned() {
		assertEquals("Oops: broken", ServerCheckMessages.cleanBody(
			"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!DOCTYPE html PUBLIC"
				+ " \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"x.dtd\">\n"
				+ "<html xmlns=\"http://www.w3.org/1999/xhtml\"><head><title>Oops</title></head>"
				+ "<body><p>broken</p></body></html>"));
	}

	@Test
	void htmlAfterLeadingCommentIsCleaned() {
		assertEquals("Oops: broken", ServerCheckMessages.cleanBody(
			"<!-- served by a proxy > cache -->\n<html><head><title>Oops</title></head>"
				+ "<body><!-- note > here --><p>broken</p></body></html>"));
	}

	@Test
	void htmlEntitiesAreDecoded() {
		assertEquals("Error: Unsupported method ('POST') & <x> \"q\" A B &bogus; &#xZZ;",
			ServerCheckMessages.cleanBody("<html><head><title>Error</title></head><body><p>"
				+ "Unsupported method (&#39;POST&#39;) &amp; &lt;x&gt; &quot;q&quot; &#x41;&nbsp;"
				+ "&#66; &bogus; &#xZZ;</p></body></html>"));
	}

	@Test
	void entitiesAreDecodedOnce() {
		assertEquals("&lt;", ServerCheckMessages.cleanBody("<html><body>&amp;lt;</body></html>"));
	}

	@Test
	void nonHtmlBodiesAreLeftAlone() {
		assertEquals("{\"detail\":\"a &amp; b\"}",
			ServerCheckMessages.cleanBody("  {\"detail\":\"a &amp; b\"}\n"));
	}
}
