package monster.mycontact.crypto;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;

/**
 * An account's identity (docs/e2e-spec.md §3.1): one 32-byte seed, from which an X-Wing key pair (ML-KEM-768 + X25519,
 * for encryption) and a hybrid signature key (Ed25519 + ML-DSA-65) are derived. Replaces the PGP key pair.
 *
 * <p>A decrypt-only identity ({@link #decryptOnly}) holds just the X-Wing private key and the account's public bundle:
 * it opens boxes made for the account but cannot sign (the local proxy, docs/local-proxy-draft.md §3.1).
 */
public final class Identity {
	private static final SecureRandom RANDOM = new SecureRandom();

	public static final int XWING_PUBLIC = 1216;
	public static final int ED25519_PUBLIC = 32;
	public static final int MLDSA_PUBLIC = 1952;
	public static final int BUNDLE = 1 + XWING_PUBLIC + ED25519_PUBLIC + MLDSA_PUBLIC;
	public static final int SIGNATURE = 64 + 3309;
	private static final byte BUNDLE_VERSION = 1;
	private static final byte WRAP_VERSION = 1;
	private static final byte[] SIG_PREFIX = Kdf.ascii("monster-sig-v1");

	/** Null for a decrypt-only identity. */
	private final byte[] seed;
	private final byte[] xwingSeed;
	private final XWingPrivateKeyParameters xwing;
	private final Ed25519PrivateKeyParameters ed25519;
	private final MLDSAPrivateKeyParameters mldsa;
	private final PublicBundle bundle;

	private Identity(byte[] seed) {
		if (seed.length != 32) throw new IllegalArgumentException("identity seed must be 32 bytes");
		this.seed = seed.clone();
		xwingSeed = Kdf.hkdf(seed, "monster-xwing-v1");
		xwing = new XWingPrivateKeyParameters(xwingSeed);
		ed25519 = new Ed25519PrivateKeyParameters(Kdf.hkdf(seed, "monster-ed25519-v1"), 0);
		mldsa = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, Kdf.hkdf(seed, "monster-mldsa65-v1"));
		bundle = new PublicBundle(Kdf.concat(new byte[] { BUNDLE_VERSION }, xwing.getPublicKeyParameters().getEncoded(),
				ed25519.generatePublicKey().getEncoded(), mldsa.getPublicKeyParameters().getEncoded()));
	}

	private Identity(byte[] xwingSeed, PublicBundle bundle) {
		if (xwingSeed == null || xwingSeed.length != 32) throw new IllegalArgumentException("X-Wing private key must be 32 bytes");
		seed = null;
		this.xwingSeed = xwingSeed.clone();
		xwing = new XWingPrivateKeyParameters(this.xwingSeed);
		ed25519 = null;
		mldsa = null;
		if (!MessageDigest.isEqual(xwing.getPublicKeyParameters().getEncoded(), bundle.xwing()))
			throw new IllegalArgumentException("the X-Wing key does not match the bundle");
		this.bundle = bundle;
	}

	/**
	 * An identity that can only open boxes: the X-Wing private key ({@link #decryptionKey()} of the full identity) and
	 * the account's public bundle, whose X-Wing part must be the key's. Signing, {@link #seed()} and {@link #wrap} throw
	 * IllegalStateException.
	 */
	public static Identity decryptOnly(byte[] xwingPrivate, PublicBundle bundle) {
		return new Identity(xwingPrivate, bundle);
	}

	public static Identity generate() {
		byte[] seed = new byte[32];
		RANDOM.nextBytes(seed);
		return new Identity(seed);
	}

	public static Identity fromSeed(byte[] seed) {
		return new Identity(seed);
	}

	public byte[] seed() {
		return signing().clone();
	}

	/** False for a decrypt-only identity. */
	public boolean canSign() {
		return seed != null;
	}

	/** The X-Wing private key (32 bytes, HKDF(seed, "monster-xwing-v1")): opens boxes, cannot sign. */
	public byte[] decryptionKey() {
		return xwingSeed.clone();
	}

	private byte[] signing() {
		if (seed == null) throw new IllegalStateException("a decrypt-only identity cannot sign");
		return seed;
	}

	public PublicBundle bundle() {
		return bundle;
	}

	XWingPrivateKeyParameters xwing() {
		return xwing;
	}

	/** account.identity: 0x01 || Aead(derive(AK, "identity"), seed, "monster-identity:" + user id). */
	public byte[] wrap(byte[] accountKey, String userId) {
		return Kdf.concat(new byte[] { WRAP_VERSION }, Aead.seal(AccountKeys.derive(accountKey, "identity"), signing(), aad(userId)));
	}

	public static Identity unwrap(byte[] wrapped, byte[] accountKey, String userId) throws GeneralSecurityException {
		if (wrapped == null || wrapped.length < 2 || wrapped[0] != WRAP_VERSION) throw new GeneralSecurityException("unknown identity wrap");
		return new Identity(Aead.open(AccountKeys.derive(accountKey, "identity"), Arrays.copyOfRange(wrapped, 1, wrapped.length), aad(userId)));
	}

	/** The hybrid signature (§3.3): Ed25519 (64 bytes) || ML-DSA-65 (3309 bytes) over the framed message. */
	public byte[] sign(String context, byte[] recipientFingerprint, byte[] message) {
		signing();
		byte[] framed = frame(context, recipientFingerprint, message);
		Ed25519Signer ed = new Ed25519Signer();
		ed.init(true, ed25519);
		ed.update(framed, 0, framed.length);
		MLDSASigner ml = new MLDSASigner();
		ml.init(true, new ParametersWithRandom(mldsa, RANDOM));
		ml.update(framed, 0, framed.length);
		try {
			return Kdf.concat(ed.generateSignature(), ml.generateSignature());
		} catch (CryptoException e) {
			throw new IllegalStateException(e);
		}
	}

	/** A rotation statement (§9): the old identity vouches for the new bundle. */
	public byte[] signRotation(PublicBundle next) {
		return sign("rotate", bundle.fingerprint(), next.encoded());
	}

	static byte[] frame(String context, byte[] recipientFingerprint, byte[] message) {
		byte[] ctx = Kdf.ascii(context);
		if (ctx.length > 0xffff || recipientFingerprint.length != 32) throw new IllegalArgumentException("bad signature frame");
		return Kdf.concat(SIG_PREFIX, ByteBuffer.allocate(2).putShort((short) ctx.length).array(), ctx, recipientFingerprint, message);
	}

	private static byte[] aad(String userId) {
		return Kdf.ascii("monster-identity:" + userId);
	}

	/** The public part, as stored in account.public_key and compared by fingerprint. */
	public static final class PublicBundle {
		private final byte[] encoded;

		public PublicBundle(byte[] encoded) {
			if (encoded == null || encoded.length != BUNDLE || encoded[0] != BUNDLE_VERSION) throw new IllegalArgumentException("not a public bundle");
			this.encoded = encoded.clone();
		}

		public byte[] encoded() {
			return encoded.clone();
		}

		/** SHA-256 of the bundle. */
		public byte[] fingerprint() {
			return Kdf.sha256(encoded);
		}

		byte[] xwing() {
			return Arrays.copyOfRange(encoded, 1, 1 + XWING_PUBLIC);
		}

		/** True if both signatures verify. */
		public boolean verify(String context, byte[] recipientFingerprint, byte[] message, byte[] signature) {
			if (signature == null || signature.length != SIGNATURE) return false;
			byte[] framed = frame(context, recipientFingerprint, message);
			Ed25519Signer ed = new Ed25519Signer();
			ed.init(false, new Ed25519PublicKeyParameters(encoded, 1 + XWING_PUBLIC));
			ed.update(framed, 0, framed.length);
			boolean edOk = ed.verifySignature(Arrays.copyOf(signature, 64));
			MLDSASigner ml = new MLDSASigner();
			ml.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65,
					Arrays.copyOfRange(encoded, 1 + XWING_PUBLIC + ED25519_PUBLIC, BUNDLE)));
			ml.update(framed, 0, framed.length);
			boolean mlOk = ml.verifySignature(Arrays.copyOfRange(signature, 64, SIGNATURE));
			return edOk & mlOk;
		}

		/** True if this bundle's identity vouched for the next one. */
		public boolean verifyRotation(PublicBundle next, byte[] statement) {
			return verify("rotate", fingerprint(), next.encoded(), statement);
		}

		@Override
		public boolean equals(Object o) {
			return o instanceof PublicBundle other && MessageDigest.isEqual(encoded, other.encoded);
		}

		@Override
		public int hashCode() {
			return Arrays.hashCode(encoded);
		}
	}
}
