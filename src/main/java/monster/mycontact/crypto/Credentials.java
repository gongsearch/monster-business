package monster.mycontact.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Arrays;

/**
 * Login credentials of end-to-end encrypted accounts (docs/e2e-spec.md §3): the password never leaves the device.
 *
 * <pre>
 * password ──Argon2id(salt, m, t, p)──▶ master key (never stored, never sent)
 * master   ──HKDF "monster-auth-v2"──▶ auth key: sent at login, the server keeps only an HMAC of it
 * master   ──HKDF "monster-wrap-v2"──▶ wrap key: opens the account key, never leaves the device
 * </pre>
 *
 * The password is normalised to Unicode NFC, so the same password typed on different keyboards gives the same keys.
 */
public final class Credentials {
	private static final SecureRandom RANDOM = new SecureRandom();

	/** Settings for new accounts and password changes. */
	public static final int MEMORY_KIB = 64 * 1024;
	public static final int ITERATIONS = 3;
	public static final int PARALLELISM = 1;
	/** Clients refuse weaker settings (a server handing them out could make guessing cheap), and absurd ones. */
	public static final int MIN_MEMORY_KIB = 64 * 1024; // what every account uses (security review #29)
	public static final int MIN_ITERATIONS = 3;
	public static final int MAX_MEMORY_KIB = 1024 * 1024;
	public static final int MAX_ITERATIONS = 10;
	public static final int MAX_PARALLELISM = 8;

	private static final byte KEY_WRAP_VERSION = 2;

	private Credentials() {
	}

	/** Argon2id settings of one account, stored in login.kdf. */
	public record Params(byte[] salt, int memoryKib, int iterations, int parallelism) {
		public Params {
			if (salt == null || salt.length != 16) throw new IllegalArgumentException("salt must be 16 bytes");
		}

		/** True if a client may use these settings. */
		public boolean acceptable() {
			return memoryKib >= MIN_MEMORY_KIB && memoryKib <= MAX_MEMORY_KIB && iterations >= MIN_ITERATIONS
					&& iterations <= MAX_ITERATIONS && parallelism >= 1 && parallelism <= MAX_PARALLELISM;
		}

		/** True if the account should get today's settings at the next login. */
		public boolean outdated() {
			return memoryKib < MEMORY_KIB || iterations < ITERATIONS;
		}
	}

	/** A fresh salt with today's settings: at signup and at every password change. */
	public static Params newParams() {
		byte[] salt = new byte[16];
		RANDOM.nextBytes(salt);
		return new Params(salt, MEMORY_KIB, ITERATIONS, PARALLELISM);
	}

	/** The master key. Refuses settings a client must not accept. */
	public static byte[] master(String password, Params params) {
		if (!params.acceptable()) throw new IllegalArgumentException("unacceptable key derivation settings");
		return Kdf.argon2id(normalize(password).getBytes(StandardCharsets.UTF_8), params.salt(), params.memoryKib(),
				params.iterations(), params.parallelism());
	}

	public static byte[] authKey(byte[] master) {
		return Kdf.hkdf(master, "monster-auth-v2");
	}

	public static byte[] wrapKey(byte[] master) {
		return Kdf.hkdf(master, "monster-wrap-v2");
	}

	/** account.key_wrap, version 2: 0x02 || Aead(wrap key, account key, "monster-account-key-v2:" + user id). */
	public static byte[] wrapAccountKey(byte[] accountKey, byte[] wrapKey, String userId) {
		return Kdf.concat(new byte[] { KEY_WRAP_VERSION }, Aead.seal(wrapKey, accountKey, aad(userId)));
	}

	public static byte[] unwrapAccountKey(byte[] wrapped, byte[] wrapKey, String userId) throws GeneralSecurityException {
		if (wrapped == null || wrapped.length < 2 || wrapped[0] != KEY_WRAP_VERSION) throw new GeneralSecurityException("unknown key wrap");
		return Aead.open(wrapKey, Arrays.copyOfRange(wrapped, 1, wrapped.length), aad(userId));
	}

	static String normalize(String password) {
		return Normalizer.normalize(password, Normalizer.Form.NFC);
	}

	private static byte[] aad(String userId) {
		return Kdf.ascii("monster-account-key-v2:" + userId);
	}
}
