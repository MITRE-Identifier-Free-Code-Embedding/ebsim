package ghidra.features.bsim.embedding.util;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;


import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class HashUtilities {

	private HashUtilities() {
	}

	public static String md5Hex(String text) {
		return digestHex("MD5", text.getBytes(StandardCharsets.UTF_8));
	}

	public static MessageDigest sha256Digest() {
		try {
			return MessageDigest.getInstance("SHA-256");
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 is not available", e);
		}
	}

	public static String digestHex(MessageDigest digest) {
		return hex(digest.digest());
	}

	private static String digestHex(String algorithm, byte[] bytes) {
		try {
			return hex(MessageDigest.getInstance(algorithm).digest(bytes));
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(algorithm + " is not available", e);
		}
	}

	private static String hex(byte[] bytes) {
		StringBuilder builder = new StringBuilder(bytes.length * 2);
		for (byte value : bytes) {
			builder.append(Character.forDigit((value >>> 4) & 0xf, 16));
			builder.append(Character.forDigit(value & 0xf, 16));
		}
		return builder.toString();
	}
}
