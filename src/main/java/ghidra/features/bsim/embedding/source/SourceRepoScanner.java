package ghidra.features.bsim.embedding.source;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.IOException;
import java.lang.ref.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.*;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class SourceRepoScanner {

	private static final Set<String> C_EXTENSIONS = Set.of(".c");
	private static final Set<String> CPP_EXTENSIONS =
		Set.of(".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".ipp", ".inl");
	private static final Set<String> HEADER_EXTENSIONS = Set.of(".h");
	private static final Set<String> IGNORED_DIRECTORIES = Set.of(".git", ".hg", ".svn", "build",
		"out", "target", "bin", "obj", "node_modules", "vendor", "third_party", "external",
		"deps", ".gradle", ".idea", ".vs");

	public SourceScanResult scan(ResolvedSourceRepo repo, long maxFileBytes, TaskMonitor monitor)
			throws IOException, CancelledException {
		return scan(repo, maxFileBytes, null, monitor);
	}

	public SourceScanResult scan(ResolvedSourceRepo repo, long maxFileBytes, Path scanCacheDirectory,
			TaskMonitor monitor)
			throws IOException, CancelledException {
		List<SourceFile> supportedFiles = new ArrayList<>();
		List<SourceFile> files = new ArrayList<>();
		ScanCounters counters = new ScanCounters();
		Files.walkFileTree(repo.root(), new SimpleFileVisitor<>() {
			@Override
			public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs)
					throws IOException {
				if (!dir.equals(repo.root()) && shouldIgnoreDirectory(dir.getFileName().toString())) {
					return FileVisitResult.SKIP_SUBTREE;
				}
				return FileVisitResult.CONTINUE;
			}

			@Override
			public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
				if (!attrs.isRegularFile()) {
					return FileVisitResult.CONTINUE;
				}
				String extension = extension(file);
				if (!isSupported(extension)) {
					return FileVisitResult.CONTINUE;
				}
				SourceFile sourceFile = new SourceFile(file, relativePath(repo, file), extension,
					attrs.size(), attrs.lastModifiedTime().toMillis());
				supportedFiles.add(sourceFile);
				if (C_EXTENSIONS.contains(extension)) {
					counters.cBytes += attrs.size();
				}
				else if (CPP_EXTENSIONS.contains(extension)) {
					counters.cppBytes += attrs.size();
				}
				else {
					counters.headerBytes += attrs.size();
				}
				if (attrs.size() > maxFileBytes) {
					counters.skippedFiles++;
					return FileVisitResult.CONTINUE;
				}
				files.add(sourceFile);
				return FileVisitResult.CONTINUE;
			}
		});
		supportedFiles.sort(Comparator.comparing(SourceFile::relativePath));
		files.sort(Comparator.comparing(SourceFile::relativePath));

		SourceLanguage primaryLanguage = primaryLanguage(counters);
		String fingerprint = sourceFingerprint(repo, maxFileBytes, supportedFiles);
		if (scanCacheDirectory != null) {
			try {
				SourceScanResult cached = SourceScanCache.load(repo, maxFileBytes, fingerprint,
					scanCacheDirectory, monitor);
				if (cached != null) {
					return cached;
				}
			}
			catch (IOException e) {
				monitor.setMessage("Ignoring source parse cache");
			}
		}

		List<BsimLikeFunction> functions = new ArrayList<>();
		SourceFunctionExtractor extractor = new SourceFunctionExtractor();
		monitor.initialize(files.size());
		ProgressEstimate eta = ProgressEstimate.start(files.size());
		for (SourceFile sourceFile : files) {
			monitor.checkCancelled();
			Path file = sourceFile.path();
			eta.setMessage(monitor, "Parsing " + sourceFile.relativePath());
			ParserLanguage parserLanguage = parserLanguage(file, primaryLanguage);
			try {
				String text = Files.readString(file, StandardCharsets.UTF_8);
				functions.addAll(extractor.extract(repo, primaryLanguage, parserLanguage, file, text));
			}
			catch (IOException | RuntimeException e) {
				counters.skippedFiles++;
			}
			eta.increment(monitor);
		}
		SourceScanResult result = new SourceScanResult(repo, primaryLanguage, files.size(),
			counters.skippedFiles,
			functions);
		if (scanCacheDirectory != null) {
			SourceScanCache.save(result, maxFileBytes, fingerprint, scanCacheDirectory, monitor);
		}
		return result;
	}

	private static String sourceFingerprint(ResolvedSourceRepo repo, long maxFileBytes,
			List<SourceFile> files) {
		MessageDigest digest = HashUtilities.sha256Digest();
		updateDigest(digest, repo.sourceUri());
		updateDigest(digest, repo.repository());
		updateDigest(digest, repo.reference());
		updateDigest(digest, repo.root().toAbsolutePath().normalize().toString());
		updateDigest(digest, Long.toString(maxFileBytes));
		for (SourceFile file : files) {
			updateDigest(digest, file.relativePath());
			updateDigest(digest, file.extension());
			updateDigest(digest, Long.toString(file.size()));
			updateDigest(digest, Long.toString(file.modifiedMillis()));
		}
		return HashUtilities.digestHex(digest);
	}

	private static void updateDigest(MessageDigest digest, String text) {
		digest.update(text.getBytes(StandardCharsets.UTF_8));
		digest.update((byte) 0);
	}

	private static String relativePath(ResolvedSourceRepo repo, Path file) {
		return repo.root().relativize(file).toString().replace('\\', '/');
	}

	private static boolean shouldIgnoreDirectory(String name) {
		return IGNORED_DIRECTORIES.contains(name) || name.startsWith("cmake-build-");
	}

	private static boolean isSupported(String extension) {
		return C_EXTENSIONS.contains(extension) || CPP_EXTENSIONS.contains(extension) ||
			HEADER_EXTENSIONS.contains(extension);
	}

	private static ParserLanguage parserLanguage(Path file, SourceLanguage primaryLanguage) {
		String extension = extension(file);
		if (C_EXTENSIONS.contains(extension)) {
			return ParserLanguage.C;
		}
		if (CPP_EXTENSIONS.contains(extension)) {
			return ParserLanguage.CPP;
		}
		return primaryLanguage == SourceLanguage.C ? ParserLanguage.C : ParserLanguage.CPP;
	}

	private static SourceLanguage primaryLanguage(ScanCounters counters) {
		if (counters.cBytes > 0 && counters.cppBytes > 0) {
			return SourceLanguage.MIXED;
		}
		if (counters.cppBytes > 0) {
			return SourceLanguage.CPP;
		}
		if (counters.cBytes > 0) {
			return SourceLanguage.C;
		}
		return counters.headerBytes > 0 ? SourceLanguage.CPP : SourceLanguage.MIXED;
	}

	private static String extension(Path file) {
		String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
		int index = name.lastIndexOf('.');
		return index < 0 ? "" : name.substring(index);
	}

	private enum ParserLanguage {
		C, CPP
	}

	private static final class ScanCounters {
		private long cBytes;
		private long cppBytes;
		private long headerBytes;
		private int skippedFiles;
	}

	private record SourceFile(Path path, String relativePath, String extension, long size,
		long modifiedMillis) {
	}

	static final class SourceFunctionExtractor {
		private final org.treesitter.TSLanguage cLanguage = new org.treesitter.TreeSitterC();
		private final org.treesitter.TSLanguage cppLanguage = new org.treesitter.TreeSitterCpp();
		private final org.treesitter.TSParser cParser = createParser(cLanguage);
		private final org.treesitter.TSParser cppParser = createParser(cppLanguage);

		List<BsimLikeFunction> extract(ResolvedSourceRepo repo, SourceLanguage primaryLanguage,
				ParserLanguage parserLanguage, Path file, String text) {
			if (!couldContainFunctionDefinition(text)) {
				return List.of();
			}
			org.treesitter.TSParser parser = parser(parserLanguage);
			org.treesitter.TSLanguage language = language(parserLanguage);
			parser.reset();
			org.treesitter.TSTree tree = parser.parseString(null, text);
			if (tree == null) {
				return List.of();
			}
			byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
			List<BsimLikeFunction> functions = new ArrayList<>();
			try {
				collectFunctions(repo, primaryLanguage, file, bytes, tree.getRootNode(), functions);
				return functions;
			}
			finally {
				// Child TSNode wrappers do not retain TSTree; keep native tree memory alive here.
				Reference.reachabilityFence(tree);
				Reference.reachabilityFence(parser);
				Reference.reachabilityFence(language);
			}
		}

		private org.treesitter.TSParser parser(ParserLanguage parserLanguage) {
			return parserLanguage == ParserLanguage.C ? cParser : cppParser;
		}

		private org.treesitter.TSLanguage language(ParserLanguage parserLanguage) {
			return parserLanguage == ParserLanguage.C ? cLanguage : cppLanguage;
		}

		private static org.treesitter.TSParser createParser(org.treesitter.TSLanguage language) {
			org.treesitter.TSParser parser = new org.treesitter.TSParser();
			parser.setLanguage(language);
			return parser;
		}

		private static boolean couldContainFunctionDefinition(String text) {
			return text.indexOf('{') >= 0 && text.indexOf(')') >= 0;
		}

		private void collectFunctions(ResolvedSourceRepo repo, SourceLanguage primaryLanguage, Path file,
				byte[] bytes, org.treesitter.TSNode node, List<BsimLikeFunction> functions) {
			ArrayDeque<org.treesitter.TSNode> pending = new ArrayDeque<>();
			pending.push(node);
			while (!pending.isEmpty()) {
				org.treesitter.TSNode current = pending.pop();
				if (isNull(current)) {
					continue;
				}
				if ("function_definition".equals(current.getType())) {
					BsimLikeFunction function =
						toFunction(repo, primaryLanguage, file, bytes, current);
					if (function != null) {
						functions.add(function);
					}
					continue;
				}
				for (int i = current.getNamedChildCount() - 1; i >= 0; i--) {
					pending.push(current.getNamedChild(i));
				}
			}
		}

		private BsimLikeFunction toFunction(ResolvedSourceRepo repo, SourceLanguage primaryLanguage,
				Path file, byte[] bytes, org.treesitter.TSNode functionNode) {
			org.treesitter.TSNode bodyNode = functionNode.getChildByFieldName("body");
			org.treesitter.TSNode declarator = functionNode.getChildByFieldName("declarator");
			if (isNull(bodyNode) || isNull(declarator)) {
				return null;
			}
			String simpleName = functionName(declarator, bytes);
			if (simpleName.isBlank()) {
				return null;
			}
			org.treesitter.TSNode effectiveNode = effectiveFunctionNode(functionNode);
			String exactSource = slice(bytes, effectiveNode.getStartByte(), effectiveNode.getEndByte());
			String signature = normalize(slice(bytes, effectiveNode.getStartByte(),
				bodyNode.getStartByte()));
			String body = slice(bytes, bodyNode.getStartByte(), bodyNode.getEndByte());
			String normalizedPayload = signature + "\n" + normalize(body);
			if (!isInformative(body)) {
				return null;
			}
			String qualifiedName = qualify(functionNode, simpleName, bytes);
			Path relativePath = repo.root().relativize(file);
			int startLine = effectiveNode.getStartPoint().getRow() + 1;
			int endLine = effectiveNode.getEndPoint().getRow() + 1;
			String sourceKey = repo.sourceUri() + "\n" + repo.reference() + "\n" +
				relativePath + "\n" + effectiveNode.getStartByte() + "\n" +
				effectiveNode.getEndByte() + "\n" + qualifiedName + "\n" + normalizedPayload;
			String stableId = "source:" + HashUtilities.md5Hex(sourceKey);
			String md5 = HashUtilities.md5Hex(repo.sourceUri() + "\n" + repo.reference());
			long address = Integer.toUnsignedLong(startLine);
			return new BsimLikeFunction(md5, repo.repository(), primaryLanguage.displayName(),
				"source", qualifiedName, address, normalizedPayload, stableId,
				FunctionOrigin.SOURCE_REPO, "source:" + primaryLanguage.displayName(), exactSource,
				repo.sourceUri(), repo.repository(), repo.reference(), relativePath.toString(),
				startLine, endLine, effectiveNode.getStartByte(), effectiveNode.getEndByte());
		}

		private static org.treesitter.TSNode effectiveFunctionNode(org.treesitter.TSNode functionNode) {
			org.treesitter.TSNode parent = functionNode.getParent();
			if (!isNull(parent) && "template_declaration".equals(parent.getType())) {
				return parent;
			}
			return functionNode;
		}

		private static String functionName(org.treesitter.TSNode node, byte[] bytes) {
			ArrayDeque<org.treesitter.TSNode> pending = new ArrayDeque<>();
			pending.push(node);
			while (!pending.isEmpty()) {
				org.treesitter.TSNode current = pending.pop();
				if (isNull(current)) {
					continue;
				}
				String type = current.getType();
				if (Set.of("identifier", "field_identifier", "operator_name", "destructor_name",
					"qualified_identifier", "scoped_identifier").contains(type)) {
					return compactIdentifier(slice(bytes, current.getStartByte(), current.getEndByte()));
				}
				org.treesitter.TSNode declarator = current.getChildByFieldName("declarator");
				if (!isNull(declarator)) {
					pending.push(declarator);
					continue;
				}
				for (int i = 0; i < current.getNamedChildCount(); i++) {
					pending.push(current.getNamedChild(i));
				}
			}
			return "";
		}

		private static String qualify(org.treesitter.TSNode functionNode, String simpleName,
				byte[] bytes) {
			if (simpleName.contains("::")) {
				return simpleName;
			}
			List<String> scopes = new ArrayList<>();
			org.treesitter.TSNode parent = functionNode.getParent();
			while (!isNull(parent)) {
				String type = parent.getType();
				if (Set.of("namespace_definition", "class_specifier", "struct_specifier",
					"union_specifier").contains(type)) {
					org.treesitter.TSNode name = parent.getChildByFieldName("name");
					if (!isNull(name)) {
						scopes.add(compactIdentifier(slice(bytes, name.getStartByte(),
							name.getEndByte())));
					}
				}
				parent = parent.getParent();
			}
			Collections.reverse(scopes);
			if (scopes.isEmpty()) {
				return simpleName;
			}
			return String.join("::", scopes) + "::" + simpleName;
		}

		private static boolean isInformative(String body) {
			String normalized = normalize(body);
			if (normalized.equals("{}") || normalized.equals("{ ; }")) {
				return false;
			}
			List<String> tokens = lexicalTokens(normalized);
			if (tokens.size() >= 12) {
				return true;
			}
			if (normalized.matches(".*\\b(if|for|while|switch|case|return)\\b.*")) {
				return true;
			}
			if (normalized.matches(".*[A-Za-z_][A-Za-z0-9_]*\\s*\\(.*\\).*")) {
				return true;
			}
			if (normalized.matches(".*(\\+=|-=|\\*=|/=|%=|=|\\+|-|\\*|/|%|\\^|&|\\|).*")) {
				return true;
			}
			return normalized.chars().filter(ch -> ch == ';').count() > 1;
		}

		private static List<String> lexicalTokens(String text) {
			List<String> tokens = new ArrayList<>();
			java.util.regex.Matcher matcher = java.util.regex.Pattern
					.compile("[A-Za-z_][A-Za-z0-9_]*|0x[0-9a-fA-F]+|\\d+|==|!=|<=|>=|&&|\\|\\||.")
					.matcher(text);
			while (matcher.find()) {
				String token = matcher.group().trim();
				if (!token.isEmpty() && !Character.isWhitespace(token.charAt(0))) {
					tokens.add(token);
				}
			}
			return tokens;
		}

		private static String normalize(String text) {
			return text.replaceAll("/\\*.*?\\*/", " ")
					.replaceAll("//[^\\r\\n]*", " ")
					.replaceAll("\\s+", " ")
					.trim();
		}

		private static String compactIdentifier(String text) {
			return text.replaceAll("\\s+", "").trim();
		}

		private static String slice(byte[] bytes, int start, int end) {
			int safeStart = Math.max(0, Math.min(start, bytes.length));
			int safeEnd = Math.max(safeStart, Math.min(end, bytes.length));
			return new String(bytes, safeStart, safeEnd - safeStart, StandardCharsets.UTF_8);
		}

		private static boolean isNull(org.treesitter.TSNode node) {
			return node == null || node.isNull();
		}
	}
}
