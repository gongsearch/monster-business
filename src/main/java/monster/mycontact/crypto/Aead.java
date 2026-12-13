package monster.mycontact.crypto;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM with a fresh random 96-bit nonce per message.
 * Output format: nonce (12 bytes) || ciphertext || tag (16 bytes).
 * The optional associated data binds a ciphertext to its context (e.g. group id + key version),
 * so a blob cannot be moved to another row without detection.
 */
public final class Aead {

	public static final int KEY_LENGTH = 32;
	private static final int NONCE_LENGTH = 12;
	private static final int TAG_BITS = 128;
	private static final SecureRandom RANDOM = new SecureRandom();

	private Aead() {
	}

	public static byte[] newKey() {
		try {
			KeyGenerator generator = KeyGenerator.getInstance("AES");
			generator.init(KEY_LENGTH * 8, RANDOM);
			return generator.generateKey().getEncoded();
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("AES not available", e);
		}
	}

	public static byte[] seal(byte[] key, byte[] plaintext, byte[] associatedData) {
		checkKey(key);
		try {
			byte[] nonce = new byte[NONCE_LENGTH];
			RANDOM.nextBytes(nonce);
			Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
			cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
			if (associatedData != null) cipher.updateAAD(associatedData);
			byte[] ciphertext = cipher.doFinal(plaintext);
			byte[] out = new byte[NONCE_LENGTH + ciphertext.length];
			System.arraycopy(nonce, 0, out, 0, NONCE_LENGTH);
			System.arraycopy(ciphertext, 0, out, NONCE_LENGTH, ciphertext.length);
			return out;
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("Encryption failed", e);
		}
	}

	/** @throws GeneralSecurityException if the blob was tampered with, or key/associated data do not match */
	public static byte[] open(byte[] key, byte[] sealed, byte[] associatedData) throws GeneralSecurityException {
		checkKey(key);
		if (sealed == null || sealed.length < NONCE_LENGTH + TAG_BITS / 8) {
			throw new GeneralSecurityException("Ciphertext too short");
		}
		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
				new GCMParameterSpec(TAG_BITS, Arrays.copyOfRange(sealed, 0, NONCE_LENGTH)));
		if (associatedData != null) cipher.updateAAD(associatedData);
		return cipher.doFinal(sealed, NONCE_LENGTH, sealed.length - NONCE_LENGTH);
	}

	private static void checkKey(byte[] key) {
		if (key == null || key.length != KEY_LENGTH) {
			throw new IllegalArgumentException("AES-256 key required");
		}
	}
}
