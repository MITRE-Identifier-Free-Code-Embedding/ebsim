package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;

import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipFile;

import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.identity.SyntheticManifest;

@Tag("packaged-manifest")
class ServeDistributionTest {
	@TempDir Path scratch;

	@Test
	void packagedCliWorksWithoutGhidraOnTheClasspath() throws Exception {
		Path root = scratch.toRealPath();
		Path module = Files.createDirectory(root.resolve("BSimEmbedding with spaces"));
		String archive = System.getProperty("ebsim.extensionZip");
		assertNotNull(archive, "buildExtension must supply ebsim.extensionZip");
		List<String> shipped = List.of("scripts/serve-embedding-model",
			"scripts/serve-embedding-model.ps1", "scripts/ebsim-serve.jar",
			"data/fingerprint/manifest.json");
		try (var zip = new ZipFile(archive)) {
			for (String name : List.of("run-remote-gpu", "compose-up", "Dockerfile", "Dockerfile.dockerignore",
					"compose.yaml", "README.md")) {
				String path = "BSimEmbedding/docs/deploy/remote-gpu-kit/" + name;
				var entry = zip.getEntry(path);
				assertNotNull(entry, path);
				assertFalse(entry.isDirectory(), path);
			}
			assertEquals(shipped.stream().filter(name -> name.startsWith("scripts/")).sorted().toList(),
				zip.stream().filter(entry -> !entry.isDirectory())
					.map(entry -> entry.getName())
					.filter(name -> name.startsWith("BSimEmbedding/scripts/"))
					.map(name -> name.substring("BSimEmbedding/".length())).sorted().toList());
			for (String name : shipped) {
				var entry = zip.getEntry("BSimEmbedding/" + name);
				assertNotNull(entry, name);
				Path target = module.resolve(name);
				Files.createDirectories(target.getParent());
				try (var in = zip.getInputStream(entry)) {
					Files.copy(in, target);
				}
			}
		}
		Path runtime = module.resolve("scripts/ebsim-serve.jar");
		try (var jar = new ZipFile(runtime.toFile())) {
			String cli = EngineCli.class.getName().replace('.', '/') + ".class";
			assertNotNull(jar.getEntry(cli));
			assertNull(jar.getEntry("ghidra/framework/Application.class"));
			assertNull(jar.getEntry("ghidra/features/bsim/embedding/identity/FingerprintModuleData.class"));
			assertNotNull(jar.getEntry("META-INF/LICENSE-gson.txt"));
			for (var entry : jar.stream().filter(e -> e.getName().endsWith(".class")).toList()) {
				try (var in = new DataInputStream(jar.getInputStream(entry))) {
					assertEquals(0xcafebabe, in.readInt(), entry.getName());
					in.readUnsignedShort();
					int major = in.readUnsignedShort();
					assertTrue(major <= 65, entry.getName());
					if (entry.getName().equals(cli)) {
						assertEquals(65, major);
					}
				}
			}
		}

		Path manifest = module.resolve("data/fingerprint/manifest.json");
		Path movedManifest = Files.move(manifest, root.resolve("parked manifest.json"));
		assertTrue(javaJar(root, module, "--help").contains("--llama-server"));
		Files.move(movedManifest, manifest);

		var requests = new AtomicInteger();
		var stub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		stub.createContext("/", exchange -> {
			requests.incrementAndGet();
			try (exchange) {
				exchange.sendResponseHeaders(404, -1);
			}
		});
		stub.start();
		try {
			Files.writeString(root.resolve("isolated settings.properties"),
				"baseUrl=http://127.0.0.1:" + stub.getAddress().getPort() + "/\n");
			verifyPrintOnly(root, module, manifest, requests);
		}
		finally {
			stub.stop(0);
		}
	}

	private static void verifyPrintOnly(Path root, Path module, Path manifest, AtomicInteger requests)
			throws Exception {
		boolean windows = Platform.current().os().equals("windows");
		Path executable = root.resolve(windows ? "custom server.exe" : "custom server");
		if (windows) {
			Files.createFile(executable);
		}
		else {
			Files.writeString(executable, "#!/bin/sh\nexit 99\n");
			Files.setPosixFilePermissions(executable, PosixFilePermissions.fromString("rwx------"));
		}
		Path model = Files.createFile(root.resolve("custom model.gguf"));
		String output = javaJar(root, module, "--print-only", "--llama-server", executable.toString(),
			"--model", model.toString(), "--port", "auto");
		assertEquals(0, requests.get(), "Custom-file print-only contacted the loopback mirror");
		assertTrue(output.contains("--pooling"));
		assertTrue(output.contains("custom model.gguf"));
		assertFalse(output.contains("EBSIM_READY"));

		// Exercise the archive path too, with a synthetic inventory and the runtime's bundled
		// ZIP reader, and verify that strict-folder preparation stays offline.
		Path local = Files.createDirectory(root.resolve("local artifacts"));
		Platform platform = Platform.current();
		String serverName = windows ? "llama-server.exe" : "llama-server";
		byte[] archiveBytes = EngineFilesTest.zip(Map.of("engine/" + serverName, "synthetic server"));
		Files.write(local.resolve("engine.zip"), archiveBytes);
		var inventory = JsonParser.parseString(SyntheticManifest.json(3, 16, 8, 0.995))
			.getAsJsonObject();
		var server = new JsonObject();
		server.addProperty("name", "engine.zip");
		server.addProperty("kind", "server");
		server.addProperty("format", "zip");
		server.add("quant", JsonNull.INSTANCE);
		server.addProperty("os", platform.os());
		server.addProperty("arch", platform.arch());
		server.addProperty("variant", "cpu");
		server.addProperty("size", archiveBytes.length);
		server.addProperty("sha256",
			HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(archiveBytes)));
		inventory.getAsJsonArray("files").add(server);
		Files.writeString(manifest, inventory.toString());
		String pinnedOutput = javaJar(root, module, "--print-only", "--cpu", "--folder",
			local.toString(), "--model", model.toString(), "--port", "auto");
		assertEquals(0, requests.get(), "Strict-folder print-only contacted the loopback mirror");
		assertTrue(pinnedOutput.contains(serverName));
		assertFalse(pinnedOutput.contains("EBSIM_READY"));
	}

	private static String javaJar(Path root, Path module, String... options) throws Exception {
		String java21 = System.getenv("EBSIM_TEST_JAVA21");
		String java = java21 == null || java21.isBlank() ?
			Path.of(System.getProperty("java.home"), "bin",
				Platform.current().os().equals("windows") ? "java.exe" : "java").toString() : java21;
		var command = new ArrayList<>(List.of(java, "-Debsim.serve.home=" + module,
			"-Debsim.engine.settingsFile=" + root.resolve("isolated settings.properties"),
			"-Debsim.engine.cacheDir=" + root.resolve("isolated cache"), "-jar",
			module.resolve("scripts/ebsim-serve.jar").toString(), "serve"));
		command.addAll(List.of(options));
		Path output = Files.createTempFile(root, "cli-", ".txt");
		var builder = new ProcessBuilder(command).directory(root.toFile())
			.redirectErrorStream(true).redirectOutput(output.toFile());
		for (String name : List.of("CLASSPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")) {
			builder.environment().remove(name);
		}
		Process child = builder.start();
		try {
			assertTrue(child.waitFor(30, TimeUnit.SECONDS), "Packaged CLI timed out");
			String text = Files.readString(output, StandardCharsets.UTF_8);
			assertEquals(0, child.exitValue(), text);
			return text;
		}
		finally {
			if (child.isAlive()) {
				child.destroyForcibly();
				assertTrue(child.waitFor(10, TimeUnit.SECONDS), "Packaged CLI did not exit");
			}
		}
	}
}
