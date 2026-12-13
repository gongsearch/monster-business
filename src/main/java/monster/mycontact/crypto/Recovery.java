package monster.mycontact.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

/**
 * The split recovery key (docs/e2e-spec.md §4.5): R = R_mail XOR R_escrow. R_mail travels in the signup mail's link,
 * R_escrow is deposited at the escrow service; neither half alone says anything about R.
 */
public final class Recovery {
	private static final SecureRandom RANDOM = new SecureRandom();
	private static final byte WRAP_VERSION = 1;
	private static final String ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32
	private static final int CODE_BYTES = 34; // R and two check bytes

	private Recovery() {
	}

	public record Split(byte[] key, byte[] mailPart, byte[] escrowPart) {
	}

	/** A new recovery key and its two halves. */
	public static Split split() {
		byte[] key = new byte[32];
		byte[] mail = new byte[32];
		RANDOM.nextBytes(key);
		RANDOM.nextBytes(mail);
		return new Split(key, mail, xor(key, mail));
	}

	public static byte[] combine(byte[] mailPart, byte[] escrowPart) {
		if (mailPart.length != 32 || escrowPart.length != 32) throw new IllegalArgumentException("halves must be 32 bytes");
		return xor(mailPart, escrowPart);
	}

	/** account.recovery_wrap: 0x01 || Aead(HKDF(R, "monster-recovery-v2"), account key, "monster-recovery:" + user id). */
	public static byte[] wrap(byte[] accountKey, byte[] recoveryKey, String userId) {
		return Kdf.concat(new byte[] { WRAP_VERSION }, Aead.seal(Kdf.hkdf(recoveryKey, "monster-recovery-v2"), accountKey, aad(userId)));
	}

	public static byte[] unwrap(byte[] wrapped, byte[] recoveryKey, String userId) throws GeneralSecurityException {
		if (wrapped == null || wrapped.length < 2 || wrapped[0] != WRAP_VERSION) throw new GeneralSecurityException("unknown recovery wrap");
		return Aead.open(Kdf.hkdf(recoveryKey, "monster-recovery-v2"), Arrays.copyOfRange(wrapped, 1, wrapped.length), aad(userId));
	}

	/** Key of a backup protected with the recovery key instead of a passphrase (§11.1). */
	public static byte[] backupKey(byte[] recoveryKey) {
		return Kdf.hkdf(recoveryKey, "monster-backup");
	}

	/**
	 * The recovery code users keep themselves: R and the first two bytes of SHA-256(R), Crockford base32, in groups of
	 * five ("7Q2KD-…", 55 characters).
	 */
	public static String code(byte[] recoveryKey) {
		if (recoveryKey.length != 32) throw new IllegalArgumentException("recovery key must be 32 bytes");
		byte[] data = Kdf.concat(recoveryKey, Arrays.copyOf(Kdf.sha256(recoveryKey), 2));
		StringBuilder out = new StringBuilder();
		int buffer = 0, bits = 0, chars = 0;
		for (byte b : data) {
			buffer = (buffer << 8) | (b & 0xff);
			bits += 8;
			while (bits >= 5) {
				out.append(ALPHABET.charAt((buffer >> (bits - 5)) & 31));
				bits -= 5;
				if (++chars % 5 == 0) out.append('-');
			}
		}
		if (bits > 0) out.append(ALPHABET.charAt((buffer << (5 - bits)) & 31));
		return out.toString();
	}

	/** R from a typed code; lenient about case, spaces, dashes and the letters O, I and L. */
	public static byte[] parseCode(String code) throws GeneralSecurityException {
		String clean = code.toUpperCase(Locale.ROOT).replaceAll("[\\s-]", "").replace('O', '0').replace('I', '1').replace('L', '1');
		if (clean.length() != 55) throw new GeneralSecurityException("recovery code has the wrong length");
		byte[] data = new byte[CODE_BYTES];
		int buffer = 0, bits = 0, at = 0;
		for (int i = 0; i < clean.length(); i++) {
			int v = ALPHABET.indexOf(clean.charAt(i));
			if (v < 0) throw new GeneralSecurityException("recovery code has an invalid character");
			buffer = (buffer << 5) | v;
			bits += 5;
			if (bits >= 8) {
				if (at < CODE_BYTES) data[at++] = (byte) (buffer >> (bits - 8));
				bits -= 8;
			}
			buffer &= (1 << bits) - 1;
		}
		if (buffer != 0) throw new GeneralSecurityException("recovery code is damaged");
		byte[] key = Arrays.copyOf(data, 32);
		if (!MessageDigest.isEqual(Arrays.copyOfRange(data, 32, 34), Arrays.copyOf(Kdf.sha256(key), 2))) {
			throw new GeneralSecurityException("recovery code is mistyped");
		}
		return key;
	}

	private static byte[] xor(byte[] a, byte[] b) {
		byte[] out = new byte[a.length];
		for (int i = 0; i < a.length; i++) out[i] = (byte) (a[i] ^ b[i]);
		return out;
	}

	private static byte[] aad(String userId) {
		return Kdf.ascii("monster-recovery:" + userId);
	}
}
