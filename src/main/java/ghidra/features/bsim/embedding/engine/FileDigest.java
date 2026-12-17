package ghidra.features.bsim.embedding.engine;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.function.BooleanSupplier;

/** Hashes and optionally copies exactly the declared number of bytes. */
final class FileDigest {
	private FileDigest() {}

	static String copy(InputStream input, long size, OutputStream output,
			BooleanSupplier cancelled) throws IOException {
		MessageDigest digest;
		try {
			digest = MessageDigest.getInstance("SHA-256");
		}
		catch (NoSuchAlgorithmException e) {
			throw new AssertionError(e);
		}
		byte[] buffer = new byte[64 * 1024];
		while (size > 0) {
			Downloader.checkCancelled(cancelled);
			int count = input.read(buffer, 0, (int) Math.min(buffer.length, size));
			if (count < 0) {
				throw new EOFException("fewer bytes than declared");
			}
			digest.update(buffer, 0, count);
			output.write(buffer, 0, count);
			size -= count;
		}
		return HexFormat.of().formatHex(digest.digest());
	}
}
