package monster.mycontact.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

/**
 * Encryption to an X25519 public key: an ephemeral key pair per message, the shared secret hashed into an AES-256-GCM
 * key. Output: ephemeral public key (32 bytes) || Aead output. Used where a key must be handed to someone who is not
 * present and has no PGP key, e.g. the targets of a shared phonebook (docs/sharing-model.md §7.9).
 */
public final class SealedBox {

	private static final SecureRandom RANDOM = new SecureRandom();
	private static final int KEY = 32;

	private SealedBox() {
	}

	/** A new private key (32 bytes). */
	public static byte[] newPrivateKey() {
		return new X25519PrivateKeyParameters(RANDOM).getEncoded();
	}

	public static byte[] publicKey(byte[] privateKey) {
		return new X25519PrivateKeyParameters(privateKey, 0).generatePublicKey().getEncoded();
	}

	public static byte[] seal(byte[] publicKey, byte[] plaintext, byte[] associatedData) {
		X25519PrivateKeyParameters ephemeral = new X25519PrivateKeyParameters(RANDOM);
		byte[] ephemeralPublic = ephemeral.generatePublicKey().getEncoded();
		byte[] key = key(agree(ephemeral, publicKey), ephemeralPublic, publicKey);
		byte[] sealed = Aead.seal(key, plaintext, associatedData);
		byte[] out = new byte[KEY + sealed.length];
		System.arraycopy(ephemeralPublic, 0, out, 0, KEY);
		System.arraycopy(sealed, 0, out, KEY, sealed.length);
		return out;
	}

	public static byte[] open(byte[] privateKey, byte[] sealed, byte[] associatedData) throws GeneralSecurityException {
		if (sealed == null || sealed.length <= KEY) throw new GeneralSecurityException("Sealed box too short");
		X25519PrivateKeyParameters own = new X25519PrivateKeyParameters(privateKey, 0);
		byte[] ephemeralPublic = Arrays.copyOfRange(sealed, 0, KEY);
		byte[] key = key(agree(own, ephemeralPublic), ephemeralPublic, own.generatePublicKey().getEncoded());
		return Aead.open(key, Arrays.copyOfRange(sealed, KEY, sealed.length), associatedData);
	}

	private static byte[] agree(X25519PrivateKeyParameters own, byte[] otherPublic) {
		X25519Agreement agreement = new X25519Agreement();
		agreement.init(own);
		byte[] shared = new byte[agreement.getAgreementSize()];
		agreement.calculateAgreement(new X25519PublicKeyParameters(otherPublic, 0), shared, 0);
		return shared;
	}

	private static byte[] key(byte[] shared, byte[] ephemeralPublic, byte[] recipientPublic) {
		try {
			MessageDigest sha = MessageDigest.getInstance("SHA-256");
			sha.update("monster-sealed-box".getBytes(StandardCharsets.US_ASCII));
			sha.update(shared);
			sha.update(ephemeralPublic);
			sha.update(recipientPublic);
			return sha.digest();
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}
}
