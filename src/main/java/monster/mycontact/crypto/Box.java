package monster.mycontact.crypto;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters;

/**
 * Encryption to someone's X-Wing key (docs/e2e-spec.md §3.2), optionally signed by the sender:
 *
 * <pre>
 * box   = 0x01 || X-Wing ciphertext (1120) || Aead(HKDF(shared secret, "monster-box-v1:" + context), inner,
 *                                                 "monster-box-v1:" + context)
 * inner = 0x00 || plaintext                                                unsigned
 *       | 0x01 || sender fingerprint (32) || signature (3373) || plaintext  signed (§3.3)
 * </pre>
 *
 * The context names where the box belongs ("mailbox:&lt;id&gt;", "inbox:&lt;user&gt;", ...), so it cannot be moved.
 */
public final class Box {
	private static final SecureRandom RANDOM = new SecureRandom();
	private static final byte VERSION = 1;
	public static final int XWING_CIPHERTEXT = 1120;

	private Box() {
	}

	/** What a box held. */
	public record Opened(byte[] plaintext, byte[] senderFingerprint, byte[] signature) {
		public boolean signed() {
			return senderFingerprint != null;
		}

		/** The sender, if signed and the signature verifies with the given bundle; else an exception. */
		public byte[] verifiedBy(Identity.PublicBundle sender, String context, byte[] recipientFingerprint) throws GeneralSecurityException {
			if (!signed()) throw new GeneralSecurityException("box is not signed");
			if (!Arrays.equals(sender.fingerprint(), senderFingerprint)) throw new GeneralSecurityException("box is from someone else");
			if (!sender.verify(context, recipientFingerprint, plaintext, signature)) throw new GeneralSecurityException("bad signature");
			return plaintext;
		}
	}

	/** An unsigned box, for recipients that have nothing to check a signature against (the escrow, phonebook targets). */
	public static byte[] seal(byte[] recipientXWingPublic, String context, byte[] plaintext) {
		return sealInner(recipientXWingPublic, context, Kdf.concat(new byte[] { 0 }, plaintext));
	}

	public static byte[] seal(Identity.PublicBundle recipient, String context, byte[] plaintext) {
		return seal(recipient.xwing(), context, plaintext);
	}

	/** A box signed by the sender. */
	public static byte[] sealSigned(Identity sender, Identity.PublicBundle recipient, String context, byte[] plaintext) {
		byte[] signature = sender.sign(context, recipient.fingerprint(), plaintext);
		byte[] inner = Kdf.concat(new byte[] { 1 }, sender.bundle().fingerprint(), signature, plaintext);
		return sealInner(recipient.xwing(), context, inner);
	}

	public static Opened open(Identity recipient, String context, byte[] box) throws GeneralSecurityException {
		return open(recipient.xwing(), context, box);
	}

	/** Opens a box with a bare X-Wing seed (the escrow's key, a phonebook target's key). */
	public static Opened open(byte[] xwingSeed, String context, byte[] box) throws GeneralSecurityException {
		return open(new XWingPrivateKeyParameters(xwingSeed), context, box);
	}

	/** The X-Wing public key of a bare seed. */
	public static byte[] xwingPublic(byte[] xwingSeed) {
		return new XWingPrivateKeyParameters(xwingSeed).getPublicKeyParameters().getEncoded();
	}

	private static byte[] sealInner(byte[] recipientXWingPublic, String context, byte[] inner) {
		SecretWithEncapsulation kem = new XWingKEMGenerator(RANDOM).generateEncapsulated(new XWingPublicKeyParameters(recipientXWingPublic));
		byte[] ct = kem.getEncapsulation();
		byte[] sealed = Aead.seal(key(kem.getSecret(), context), inner, aad(context));
		return Kdf.concat(new byte[] { VERSION }, ct, sealed);
	}

	private static Opened open(XWingPrivateKeyParameters key, String context, byte[] box) throws GeneralSecurityException {
		if (box == null || box.length < 1 + XWING_CIPHERTEXT + 29 || box[0] != VERSION) throw new GeneralSecurityException("not a box");
		byte[] secret = new XWingKEMExtractor(key).extractSecret(Arrays.copyOfRange(box, 1, 1 + XWING_CIPHERTEXT));
		byte[] inner = Aead.open(key(secret, context), Arrays.copyOfRange(box, 1 + XWING_CIPHERTEXT, box.length), aad(context));
		if (inner[0] == 0) return new Opened(Arrays.copyOfRange(inner, 1, inner.length), null, null);
		if (inner[0] != 1 || inner.length < 1 + 32 + Identity.SIGNATURE) throw new GeneralSecurityException("damaged box");
		return new Opened(Arrays.copyOfRange(inner, 1 + 32 + Identity.SIGNATURE, inner.length), Arrays.copyOfRange(inner, 1, 33),
				Arrays.copyOfRange(inner, 33, 33 + Identity.SIGNATURE));
	}

	private static byte[] key(byte[] secret, String context) {
		return Kdf.hkdf(secret, "monster-box-v1:" + context);
	}

	private static byte[] aad(String context) {
		return Kdf.ascii("monster-box-v1:" + context);
	}
}
