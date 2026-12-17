package ghidra.features.bsim.embedding.engine.launcher;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static java.nio.file.StandardOpenOption.TRUNCATE_EXISTING;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.List;

/** Creates run directories and publishes private launcher files with their permissions in place. */
public final class OwnerOnlyFiles {
	private OwnerOnlyFiles() {
	}

	public static void createPrivateDirectories(Path dir) throws IOException {
		Path absolute = dir.toAbsolutePath().normalize();
		if (!Files.isDirectory(absolute, NOFOLLOW_LINKS)) {
			createMissingDirectories(absolute);
		}
		restrict(absolute, true);
	}

	private static void createMissingDirectories(Path dir) throws IOException {
		Path parent = dir.getParent();
		if (!Files.isDirectory(parent)) {
			createMissingDirectories(parent);
		}
		try {
			Files.createDirectory(dir, permissions(parent, true));
		}
		catch (FileAlreadyExistsException e) {
			if (!Files.isDirectory(dir, NOFOLLOW_LINKS)) {
				throw e;
			}
		}
		restrict(dir, true);
	}

	public static void writeAtomically(Path file, String content) throws IOException {
		Path target = file.toAbsolutePath().normalize();
		Path temp = Files.createTempFile(target.getParent(), ".engine-", ".tmp",
			permissions(target.getParent(), false));
		try {
			restrict(temp, false);
			Files.writeString(temp, content, WRITE, TRUNCATE_EXISTING, NOFOLLOW_LINKS);
			Files.move(temp, target, ATOMIC_MOVE, REPLACE_EXISTING);
		}
		finally {
			Files.deleteIfExists(temp);
		}
	}

	public static void ensurePrivateFile(Path file) throws IOException {
		if (Files.isRegularFile(file, NOFOLLOW_LINKS)) {
			restrict(file, false);
			return;
		}
		try {
			createPrivateFile(file);
		}
		catch (FileAlreadyExistsException e) {
			if (!Files.isRegularFile(file, NOFOLLOW_LINKS)) {
				throw e;
			}
			restrict(file, false);
		}
	}

	public static void createPrivateFile(Path file) throws IOException {
		Files.createFile(file, permissions(file.getParent(), false));
		try {
			restrict(file, false);
		}
		catch (IOException e) {
			Files.deleteIfExists(file);
			throw e;
		}
	}

	private static FileAttribute<?> permissions(Path parent, boolean directory) throws IOException {
		if (Files.getFileAttributeView(parent, PosixFileAttributeView.class) != null) {
			return PosixFilePermissions.asFileAttribute(
				PosixFilePermissions.fromString(directory ? "rwx------" : "rw-------"));
		}
		if (Files.getFileAttributeView(parent, AclFileAttributeView.class) != null) {
			var lookup = parent.getFileSystem().getUserPrincipalLookupService();
			UserPrincipal user = lookup.lookupPrincipalByName(System.getProperty("user.name"));
			List<AclEntry> entries = List.of(ownerEntry(user));
			return new FileAttribute<List<AclEntry>>() {
				@Override
				public String name() {
					return "acl:acl";
				}

				@Override
				public List<AclEntry> value() {
					return entries;
				}
			};
		}
		throw new IOException("Private file permissions are unavailable in " + parent);
	}

	private static void restrict(Path path, boolean directory) throws IOException {
		var posix = Files.getFileAttributeView(path, PosixFileAttributeView.class, NOFOLLOW_LINKS);
		if (posix != null) {
			var required = PosixFilePermissions.fromString(directory ? "rwx------" : "rw-------");
			if (!posix.readAttributes().permissions().equals(required)) {
				posix.setPermissions(required);
			}
			return;
		}
		var acl = Files.getFileAttributeView(path, AclFileAttributeView.class, NOFOLLOW_LINKS);
		if (acl == null) {
			throw new IOException("Private file permissions are unavailable on " + path);
		}
		List<AclEntry> required = List.of(ownerEntry(acl.getOwner()));
		// Windows may merge inherited entries with the initial ACL. Tighten it while still empty.
		if (!acl.getAcl().equals(required)) {
			acl.setAcl(required);
		}
		if (!acl.getAcl().equals(required)) {
			throw new IOException("Could not set owner-only permissions on " + path);
		}
	}

	private static AclEntry ownerEntry(UserPrincipal owner) {
		return AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
			.setPermissions(EnumSet.allOf(AclEntryPermission.class)).build();
	}
}
