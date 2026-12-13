package monster.mycontact.crypto;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.Hex;
import java.util.UUID;

/**
 * Keys derived from link tokens, and the associated data that binds each stored blob to its row (formats as the server
 * writes them today; docs/e2e-spec.md §6).
 */
public final class Tokens {
	private static final SecureRandom RANDOM = new SecureRandom();

	private Tokens() {
	}

	/** A new link token: 256 bits, base64url (43 characters). */
	public static String newToken() {
		byte[] bytes = new byte[32];
		RANDOM.nextBytes(bytes);
		// URL-safe without padding; BC's encoders, since java.util.Base64 and HexFormat are missing on older Android
		return Base64.toBase64String(bytes).replace('+', '-').replace('/', '_').replace("=", "");
	}

	// Connection invites (invites table)
	public static String inviteHash(String token) {
		return Hex.toHexString(Kdf.sha256(token));
	}

	public static byte[] invitePreviewKey(String token) {
		return Kdf.sha256("monster-invite-preview:" + token);
	}

	public static byte[] inviteKey(String token) {
		return Kdf.sha256("monster-invite-key:" + token);
	}

	/** AAD of invites.preview and invites.group_key: the hex token hash. */
	public static byte[] inviteAad(String token) {
		return Kdf.ascii(inviteHash(token));
	}

	// Phonebook invites
	public static byte[] phonebookInviteLookup(String token) {
		return Kdf.sha256("monster-pb-invite-lookup:" + token);
	}

	public static byte[] phonebookInviteKey(String token) {
		return Kdf.sha256("monster-pb-invite-key:" + token);
	}

	// Delegation invites
	public static byte[] delegationInviteLookup(String token) {
		return Kdf.sha256("monster-dlg-invite-lookup:" + token);
	}

	public static byte[] delegationInviteKey(String token) {
		return Kdf.sha256("monster-dlg-invite-key:" + token);
	}

	// Associated data of stored blobs
	public static byte[] viewAad(UUID groupDataId, int keyVersion) {
		return ByteBuffer.allocate(20).putLong(groupDataId.getMostSignificantBits()).putLong(groupDataId.getLeastSignificantBits())
				.putInt(keyVersion).array();
	}

	public static byte[] photoAad(UUID photoId) {
		return ByteBuffer.allocate(16).putLong(photoId.getMostSignificantBits()).putLong(photoId.getLeastSignificantBits()).array();
	}

	public static byte[] listAad(String userId) {
		return Kdf.ascii("monster-list:" + userId);
	}

	public static byte[] ownContactAad(String userId, String contactId) {
		return Kdf.ascii("monster-own:" + userId + ":" + contactId);
	}

	public static byte[] appPasswordLabelAad(String userId, String id) {
		return Kdf.ascii("monster-app-password:" + userId + ":" + id);
	}

	public static byte[] phonebookAad(String phonebookId) {
		return Kdf.ascii("monster-phonebook:" + phonebookId);
	}

	public static byte[] phonebookPartAad(String phonebookId, String partId) {
		return Kdf.ascii("monster-phonebook-part:" + phonebookId + ":" + partId);
	}

	public static byte[] profileAad(String userId) {
		return Kdf.ascii("monster-profile:" + userId);
	}

	public static byte[] photoRefAad(String userId) {
		return Kdf.ascii("monster-photo-ref:" + userId);
	}

	public static byte[] groupAad(String userId, String groupId) {
		return Kdf.ascii("monster-group:" + userId + ":" + groupId);
	}
}
