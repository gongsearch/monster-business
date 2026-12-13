package monster.mycontact.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.util.encoders.Base64;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * The account key: 32 random bytes per user that unlock everything of that user (the PGP private key's passphrase
 * and the connection list are derived from it). It is stored twice, never in the clear:
 *
 * - wrapped with a key derived from the password (Argon2id + AES-GCM): login opens it;
 * - wrapped to the escrow service's public key: only the escrow service opens it, for a password reset.
 *
 * The password itself is not stored in any form that can be turned back into it.
 */
public final class AccountKeys {

	private static final SecureRandom RANDOM = new SecureRandom();
	private static final byte VERSION = 1;
	private static final int SALT_BYTES = 16;
	private static final int MEMORY_KIB = 19 * 1024;
	private static final int ITERATIONS = 2;
	private static final byte[] WRAP_AAD = "monster-account-key".getBytes(StandardCharsets.US_ASCII);

	private AccountKeys() {
	}

	public static byte[] newKey() {
		byte[] key = new byte[32];
		RANDOM.nextBytes(key);
		return key;
	}

	/** Independent keys for independent purposes. */
	public static byte[] derive(byte[] accountKey, String purpose) {
		try {
			Mac mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(accountKey, "HmacSHA256"));
			return mac.doFinal(("monster-account:" + purpose).getBytes(StandardCharsets.UTF_8));
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	/** Proof that a client holds the account key (docs/e2e-spec.md §4.4–4.5); sent instead of the password. */
	public static byte[] proof(byte[] accountKey) {
		return derive(accountKey, "verifier");
	}

	/** What the server stores to check a proof: account.ak_verifier. */
	public static byte[] verifier(byte[] accountKey) {
		return Kdf.sha256(proof(accountKey));
	}

	/** Passphrase of the user's PGP private key (accounts before the upgrade, §12). */
	public static String passphrase(byte[] accountKey) {
		return Base64.toBase64String(derive(accountKey, "pgp-passphrase")); // BC's encoder: java.util.Base64 needs Android 8
	}

	/** version || salt || AES-GCM(Argon2id(password, salt), account key). */
	public static byte[] wrapWithPassword(byte[] accountKey, String password) {
		byte[] salt = new byte[SALT_BYTES];
		RANDOM.nextBytes(salt);
		byte[] sealed = Aead.seal(kek(password, salt), accountKey, WRAP_AAD);
		return ByteBuffer.allocate(1 + SALT_BYTES + sealed.length).put(VERSION).put(salt).put(sealed).array();
	}

	/** The account key, or an exception if the password is wrong or the data damaged. */
	public static byte[] unwrapWithPassword(byte[] wrapped, String password) throws GeneralSecurityException {
		if (wrapped == null || wrapped.length < 1 + SALT_BYTES + 1 || wrapped[0] != VERSION) throw new GeneralSecurityException("unknown key wrap");
		byte[] salt = Arrays.copyOfRange(wrapped, 1, 1 + SALT_BYTES);
		return Aead.open(kek(password, salt), Arrays.copyOfRange(wrapped, 1 + SALT_BYTES, wrapped.length), WRAP_AAD);
	}

	private static byte[] kek(String password, byte[] salt) {
		Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
				.withVersion(Argon2Parameters.ARGON2_VERSION_13)
				.withSalt(salt).withMemoryAsKB(MEMORY_KIB).withIterations(ITERATIONS).withParallelism(1)
				.build();
		Argon2BytesGenerator generator = new Argon2BytesGenerator();
		generator.init(params);
		byte[] out = new byte[32];
		generator.generateBytes(password.getBytes(StandardCharsets.UTF_8), out);
		return out;
	}
}
