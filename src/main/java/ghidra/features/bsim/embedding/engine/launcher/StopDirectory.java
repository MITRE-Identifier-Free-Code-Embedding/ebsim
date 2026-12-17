package ghidra.features.bsim.embedding.engine.launcher;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.CREATE_NEW;
import static java.nio.file.StandardOpenOption.READ;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.UUID;

/** Keeps manual-stop operations relative to a verified, open run directory. */
public final class StopDirectory implements AutoCloseable {
	private final SecureDirectoryStream<Path> directory;
	private final Path root;

	private StopDirectory(SecureDirectoryStream<Path> directory, Path root) {
		this.directory = directory;
		this.root = root;
	}

	public static boolean supported(Path path) {
		Path root = path.toAbsolutePath().getRoot();
		if (!root.getFileSystem().supportedFileAttributeViews().contains("posix")) {
			return false;
		}
		try (var stream = Files.newDirectoryStream(root)) {
			return stream instanceof SecureDirectoryStream<?>;
		}
		catch (IOException | SecurityException e) {
			return false;
		}
	}

	public static StopDirectory open(Path path) throws IOException {
		Path absolute = path.toAbsolutePath();
		Path root = absolute.getRoot();
		if (!root.getFileSystem().supportedFileAttributeViews().contains("posix")) {
			throw unsupported();
		}
		var stream = Files.newDirectoryStream(root);
		if (!(stream instanceof SecureDirectoryStream<Path> current)) {
			stream.close();
			throw unsupported();
		}
		try {
			for (Path component : absolute) {
				if (component.toString().equals("..") || component.toString().equals(".")) {
					throw new IOException("Engine stop requires a physical run path.");
				}
				var previous = current;
				current = previous.newDirectoryStream(component, NOFOLLOW_LINKS);
				previous.close();
			}
			return new StopDirectory(current, root);
		}
		catch (IOException | RuntimeException e) {
			try {
				current.close();
			}
			catch (IOException cleanup) {
				e.addSuppressed(cleanup);
			}
			throw e;
		}
	}

	private static IOException unsupported() {
		return new IOException("This filesystem does not support secure engine stop operations.");
	}

	private Path entry(String name) {
		Path path = root.getFileSystem().getPath(name);
		if (path.isAbsolute() || path.getNameCount() != 1 ||
				name.isEmpty() || name.equals(".") || name.equals("..")) {
			throw new IllegalArgumentException("Invalid engine control filename.");
		}
		return path;
	}

	public FileChannel openFile(String name, OpenOption mode) throws IOException {
		Path file = entry(name);
		if (!directory.getFileAttributeView(file, BasicFileAttributeView.class, NOFOLLOW_LINKS)
				.readAttributes().isRegularFile()) {
			throw new IOException("Invalid engine control file.");
		}
		var channel = directory.newByteChannel(file, Set.of(mode, NOFOLLOW_LINKS));
		if (channel instanceof FileChannel fileChannel) {
			return fileChannel;
		}
		channel.close();
		throw unsupported();
	}

	InputStream input(String name) throws IOException {
		return Channels.newInputStream(openFile(name, READ));
	}

	void writeAtomically(String name, byte[] contents) throws IOException {
		Path target = entry(name);
		try {
			if (!directory.getFileAttributeView(target, BasicFileAttributeView.class, NOFOLLOW_LINKS)
					.readAttributes().isRegularFile()) {
				throw new IOException("Invalid engine control file.");
			}
		}
		catch (NoSuchFileException e) {
			// The first request has no existing record.
		}
		Path temp = entry(".stop-" + UUID.randomUUID() + ".tmp");
		var permissions = PosixFilePermissions.asFileAttribute(
			PosixFilePermissions.fromString("rw-------"));
		try (var channel = directory.newByteChannel(temp, Set.of(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
				permissions)) {
			ByteBuffer data = ByteBuffer.wrap(contents);
			while (data.hasRemaining()) {
				channel.write(data);
			}
		}
		catch (java.nio.file.FileAlreadyExistsException e) {
			// The temporary name belongs to another writer.
			throw e;
		}
		catch (IOException | RuntimeException e) {
			removeTemporary(temp, e);
			throw e;
		}
		try {
			directory.move(temp, directory, target);
		}
		catch (IOException | RuntimeException e) {
			removeTemporary(temp, e);
			throw e;
		}
	}

	private void removeTemporary(Path temp, Throwable failure) {
		try {
			directory.deleteFile(temp);
		}
		catch (IOException e) {
			failure.addSuppressed(e);
		}
	}

	@Override
	public void close() throws IOException {
		directory.close();
	}
}
