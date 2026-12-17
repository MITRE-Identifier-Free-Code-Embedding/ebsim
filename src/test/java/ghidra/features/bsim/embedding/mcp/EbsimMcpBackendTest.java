package ghidra.features.bsim.embedding.mcp;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import ghidra.program.model.listing.Program;
import io.modelcontextprotocol.spec.McpSchema;

class EbsimMcpBackendTest {

	/**
	 * A distinct, identity-comparable {@link Program} stand-in for tests that
	 * only need to prove a specific reference flowed through some plumbing
	 * (e.g. manager -> server -> tool), never that it behaves like a real
	 * program. Every method throws if actually invoked, so accidental use as
	 * a real program fails loudly rather than returning bogus data.
	 */
	static Program fakeProgram() {
		return (Program) Proxy.newProxyInstance(EbsimMcpBackendTest.class.getClassLoader(),
			new Class<?>[] { Program.class },
			(proxy, method, args) -> {
				throw new UnsupportedOperationException(
					"fakeProgram() is an identity sentinel; it does not implement " + method);
			});
	}

	static EbsimMcpTool fake(String name, boolean readOnly) {
		return new EbsimMcpTool() {
			@Override
			public String name() {
				return name;
			}

			@Override
			public String description() {
				return "d";
			}

			@Override
			public McpSchema.JsonSchema inputSchema() {
				return new McpSchema.JsonSchema("object", Map.of(), List.of(), false, null, null);
			}

			@Override
			public McpSchema.CallToolResult execute(Map<String, Object> args, Program program) {
				return McpSchema.CallToolResult.builder().addTextContent("ok:" + name).build();
			}

			@Override
			public boolean isReadOnly() {
				return readOnly;
			}
		};
	}

	@Test
	void dispatchesToRegisteredTool() {
		EbsimMcpBackend backend = new EbsimMcpBackend(false);
		backend.register(fake("ebsim_x", true));
		McpSchema.CallToolResult result = backend.call("ebsim_x", Map.of(), null);
		assertFalse(result.isError());
	}

	@Test
	void readOnlyModeHidesMutatingTools() {
		EbsimMcpBackend backend = new EbsimMcpBackend(true);
		backend.register(fake("ebsim_ro", true));
		backend.register(fake("ebsim_mut", false));
		List<String> names = backend.listTools().stream().map(McpSchema.Tool::name).toList();
		assertTrue(names.contains("ebsim_ro"));
		assertFalse(names.contains("ebsim_mut"));
	}

	@Test
	void unknownToolReturnsError() {
		McpSchema.CallToolResult result = new EbsimMcpBackend(false).call("nope", Map.of(), null);
		assertTrue(result.isError());
	}
}
