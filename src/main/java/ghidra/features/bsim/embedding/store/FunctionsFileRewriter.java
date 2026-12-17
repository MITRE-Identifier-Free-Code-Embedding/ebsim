package ghidra.features.bsim.embedding.store;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.EmbeddingProvider;
import ghidra.features.bsim.embedding.core.EmbeddingPurpose;
import ghidra.features.bsim.embedding.core.EmbeddingVector;
import ghidra.features.bsim.embedding.identity.FingerprintChecker;
import ghidra.features.bsim.embedding.identity.RebuildScope;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore.StoredFunction;
import ghidra.features.bsim.embedding.util.ProgressEstimate;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Writes a copy of {@code functions.tsv} in which only the vectors of the re-embedded rows
 * differ, for {@link LocalEmbeddingBsimStore#rebuildVectors}. Each line is copied as it is, or
 * held until its row is embedded with the rest of its batch; lines that follow a held row wait
 * with it, so the order stays. A batch is embedded at
 * {@link LocalEmbeddingBsimStore#STORE_EMBED_BATCH_SIZE} rows, or earlier when the waiting lines
 * grow large. A re-embedded row keeps every character up to and including its last tab; only the
 * vector after it is replaced.
 */
final class FunctionsFileRewriter {

	/** The characters of waiting lines after which the batch is embedded early. */
	private static final long MAX_WAITING_CHARS = 8L * 1024 * 1024;

	/**
	 * What a rewrite did.
	 *
	 * @param reembedded the rows whose vector was replaced
	 * @param unchanged the accepted rows copied as they were (differing rows only)
	 * @param keptVerbatim the blank lines, comments and rows the store does not accept
	 */
	record Counts(int reembedded, int unchanged, int keptVerbatim) {
	}

	private final int dimension;
	private final EmbeddingProvider provider;
	private final RebuildScope scope;
	private final Writer writer;
	private final ProgressEstimate eta;
	private final TaskMonitor monitor;

	/** The waiting lines: a line to copy, or a row (with its function) to re-embed. */
	private final List<Waiting> waiting = new ArrayList<>();
	private final List<BsimLikeFunction> batch =
		new ArrayList<>(LocalEmbeddingBsimStore.STORE_EMBED_BATCH_SIZE);
	private long waitingChars;

	private int reembedded;
	private int unchanged;
	private int keptVerbatim;

	private record Waiting(String line, String terminator, BsimLikeFunction function) {
	}

	private FunctionsFileRewriter(int dimension, EmbeddingProvider provider, RebuildScope scope,
			Writer writer, ProgressEstimate eta, TaskMonitor monitor) {
		this.dimension = dimension;
		this.provider = provider;
		this.scope = scope;
		this.writer = writer;
		this.eta = eta;
		this.monitor = monitor;
	}

	/**
	 * Streams {@code source} into the new file {@code target} (created, never replaced), with
	 * progress over the rows the store accepts.
	 *
	 * @param source {@code functions.tsv}
	 * @param target the new file, which must not exist
	 * @param dimension the database's vector dimension
	 * @param provider embeds the rows; a failed call makes the next use check a model server again
	 * @param scope which rows to re-embed
	 * @param monitor progress and cancellation
	 * @return the counts
	 * @throws IOException if a file cannot be read or written, or the provider's vectors do not
	 *             fit
	 * @throws CancelledException if cancelled
	 */
	static Counts rewrite(Path source, Path target, int dimension, EmbeddingProvider provider,
			RebuildScope scope, TaskMonitor monitor) throws IOException, CancelledException {
		int total = countAcceptedRows(source, dimension, monitor);
		monitor.setIndeterminate(false);
		monitor.initialize(total);
		ProgressEstimate eta = ProgressEstimate.start(total);
		try (Reader reader = Files.newBufferedReader(source, StandardCharsets.UTF_8);
				BufferedWriter writer = Files.newBufferedWriter(target, StandardCharsets.UTF_8,
					StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
			FunctionsFileRewriter rewriter =
				new FunctionsFileRewriter(dimension, provider, scope, writer, eta, monitor);
			LineReader lines = new LineReader(reader);
			String[] line;
			while ((line = lines.next()) != null) {
				monitor.checkCancelled();
				rewriter.add(line[0], line[1]);
			}
			rewriter.flush();
			return new Counts(rewriter.reembedded, rewriter.unchanged, rewriter.keptVerbatim);
		}
	}

	/** The rows {@link StoredFunction#parse} accepts: what a rebuild's progress counts. */
	private static int countAcceptedRows(Path source, int dimension, TaskMonitor monitor)
			throws IOException, CancelledException {
		monitor.setMessage("Counting stored functions");
		int rows = 0;
		long lines = 0;
		try (BufferedReader reader = Files.newBufferedReader(source, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (++lines % 1000 == 0) {
					monitor.checkCancelled();
				}
				if (!line.isBlank() && !line.startsWith("#") &&
					parse(line.split("\t", -1), dimension) != null) {
					rows++;
				}
			}
		}
		return rows;
	}

	/** The row, or null when the store does not accept it. */
	private static StoredFunction parse(String[] parts, int dimension) {
		try {
			return StoredFunction.parse(parts, dimension);
		}
		catch (IOException | RuntimeException e) {
			return null;
		}
	}

	/** Takes the next line of {@code functions.tsv}, without and then with its line break. */
	private void add(String line, String terminator) throws IOException, CancelledException {
		StoredFunction record = null;
		String[] parts = null;
		if (!line.isBlank() && !line.startsWith("#")) {
			parts = line.split("\t", -1);
			record = parse(parts, dimension);
		}
		if (record == null) {
			keptVerbatim++;
			copy(line, terminator);
			return;
		}
		if (scope == RebuildScope.DIFFERING_ROWS &&
			!LocalEmbeddingBsimStore.storedBodyDiffers(StoredFunction.storedBody(parts))) {
			unchanged++;
			copy(line, terminator);
			eta.increment(monitor);
			return;
		}
		batch.add(record.function());
		enqueue(new Waiting(line, terminator, record.function()));
	}

	private void enqueue(Waiting line) throws IOException, CancelledException {
		waiting.add(line);
		waitingChars += line.line().length() + line.terminator().length();
		if (batch.size() >= LocalEmbeddingBsimStore.STORE_EMBED_BATCH_SIZE ||
			waitingChars >= MAX_WAITING_CHARS) {
			flush();
		}
	}

	private void copy(String line, String terminator) throws IOException, CancelledException {
		if (batch.isEmpty()) {
			writer.write(line);
			writer.write(terminator);
			return;
		}
		enqueue(new Waiting(line, terminator, null));
	}

	/** Embeds the waiting rows and writes every waiting line, in order. */
	private void flush() throws IOException, CancelledException {
		if (batch.isEmpty()) {
			return;
		}
		monitor.checkCancelled();
		eta.setMessage(monitor, "Re-embedding " + batch.size() + " stored functions");
		List<EmbeddingVector> vectors = embed(batch);
		monitor.checkCancelled();
		int next = 0;
		for (Waiting line : waiting) {
			if (line.function() == null) {
				writer.write(line.line());
			}
			else {
				String row = line.line();
				writer.write(row, 0, row.lastIndexOf('\t') + 1);
				writer.write(LocalEmbeddingBsimStore.vectorToText(vectors.get(next++)));
				reembedded++;
				eta.increment(monitor);
			}
			writer.write(line.terminator());
		}
		waiting.clear();
		batch.clear();
		waitingChars = 0;
	}

	private List<EmbeddingVector> embed(List<BsimLikeFunction> functions) throws IOException {
		List<EmbeddingVector> vectors;
		try {
			vectors = provider.embedAll(functions, EmbeddingPurpose.INGEST);
			if (vectors.size() != functions.size()) {
				throw new IOException("Embedding provider returned " + vectors.size() +
					" vectors for " + functions.size() + " functions");
			}
			for (EmbeddingVector vector : vectors) {
				if (vector.dimension() != dimension) {
					throw new IOException("Embedding provider returned a vector of " +
						vector.dimension() + " dimensions; this database has " + dimension);
				}
			}
		}
		catch (IOException | RuntimeException e) {
			if (provider instanceof ModelServerEmbeddingProvider server) {
				FingerprintChecker.forget(server);
			}
			throw e;
		}
		return vectors;
	}

	/**
	 * Reads lines as {@link BufferedReader#readLine()} splits them (at {@code \n}, {@code \r} or
	 * {@code \r\n}), but keeps each line's own line break, so a rewrite can write it back.
	 */
	private static final class LineReader {
		private final Reader reader;
		private final char[] buffer = new char[8192];
		private int position;
		private int limit;
		private boolean afterCarriageReturn;

		private LineReader(Reader reader) {
			this.reader = reader;
		}

		/**
		 * The next line and its line break ({@code ""} for a last line without one), or null at
		 * the end.
		 */
		private String[] next() throws IOException {
			StringBuilder line = new StringBuilder();
			while (true) {
				if (position == limit) {
					limit = reader.read(buffer, 0, buffer.length);
					position = 0;
					if (limit <= 0) {
						limit = 0;
						if (afterCarriageReturn) {
							afterCarriageReturn = false;
							return new String[] { line.toString(), "\r" };
						}
						return line.isEmpty() ? null : new String[] { line.toString(), "" };
					}
				}
				char ch = buffer[position];
				if (afterCarriageReturn) {
					afterCarriageReturn = false;
					if (ch == '\n') {
						position++;
						return new String[] { line.toString(), "\r\n" };
					}
					return new String[] { line.toString(), "\r" };
				}
				position++;
				if (ch == '\n') {
					return new String[] { line.toString(), "\n" };
				}
				if (ch == '\r') {
					afterCarriageReturn = true;
					continue;
				}
				line.append(ch);
			}
		}
	}
}
