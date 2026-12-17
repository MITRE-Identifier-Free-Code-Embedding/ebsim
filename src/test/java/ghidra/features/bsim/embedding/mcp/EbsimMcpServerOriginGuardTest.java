package ghidra.features.bsim.embedding.mcp;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import ghidra.features.bsim.embedding.mcp.EbsimMcpServer.OriginGuardFilter;

/**
 * Direct unit tests for {@link OriginGuardFilter#isAllowedOrigin(String)}.
 * These exist specifically to catch prefix/substring matching bugs (e.g. an
 * {@code Origin} of {@code http://localhost.attacker.example} being wrongly
 * allowed because it starts with {@code http://localhost}), which an
 * integration test that never sends a hostile Origin header would miss.
 */
class EbsimMcpServerOriginGuardTest {

	@Test
	void allowsAbsentOriginAndLoopbackHosts() {
		assertTrue(OriginGuardFilter.isAllowedOrigin(null));
		assertTrue(OriginGuardFilter.isAllowedOrigin("http://localhost"));
		assertTrue(OriginGuardFilter.isAllowedOrigin("http://localhost:1234"));
		assertTrue(OriginGuardFilter.isAllowedOrigin("https://localhost:5678"));
		assertTrue(OriginGuardFilter.isAllowedOrigin("http://127.0.0.1"));
		assertTrue(OriginGuardFilter.isAllowedOrigin("http://127.0.0.1:8080"));
		assertTrue(OriginGuardFilter.isAllowedOrigin("https://127.0.0.1:8443"));
		assertTrue(OriginGuardFilter.isAllowedOrigin("http://[::1]"));
		assertTrue(OriginGuardFilter.isAllowedOrigin("http://[::1]:9090"));
	}

	@Test
	void rejectsLookalikeAndForeignOrigins() {
		assertFalse(OriginGuardFilter.isAllowedOrigin("http://localhost.attacker.example"));
		assertFalse(OriginGuardFilter.isAllowedOrigin("http://127.0.0.1.attacker.example"));
		assertFalse(OriginGuardFilter.isAllowedOrigin("http://evil.com"));
		assertFalse(OriginGuardFilter.isAllowedOrigin("https://evil.com"));
	}

	@Test
	void rejectsNonHttpSchemesAndUnparsableOrigins() {
		assertFalse(OriginGuardFilter.isAllowedOrigin("javascript:alert(1)"));
		assertFalse(OriginGuardFilter.isAllowedOrigin("file:///etc/passwd"));
		assertFalse(OriginGuardFilter.isAllowedOrigin("not a uri"));
	}
}
