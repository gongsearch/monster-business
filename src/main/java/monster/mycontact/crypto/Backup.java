package monster.mycontact.crypto;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * The encrypted backup file .mcbak (docs/e2e-spec.md §11.1): a stream of chunks, each sealed on its own, so files of
 * any size are written and read with little memory, and cut, reordered or appended chunks are detected.
 *
 * <pre>
 * "MCBAK1" || header (33 bytes: key source 1, salt 16, m, t, p and chunk size as u32)
 *          || chunks: u32 length || Aead(key, chunk, SHA-256(magic || header) || u32 index || last flag)
 * key = Argon2id(passphrase, salt, m, t, p)  (source 1)  or  HKDF(recovery key, "monster-backup")  (source 2)
 * </pre>
 */
public final class Backup {
	private static final byte[] MAGIC = "MCBAK1".getBytes(StandardCharsets.US_ASCII);
	public static final byte PASSPHRASE = 1;
	public static final byte RECOVERY_KEY = 2;
	public static final int CHUNK = 64 * 1024;
	private static final int HEADER = 1 + 16 + 4 * 4;

	private Backup() {
	}

	/** The header of a backup and the key it was made with. */
	public record Header(byte source, byte[] salt, int memoryKib, int iterations, int parallelism, int chunkSize) {
		byte[] encoded() {
			return ByteBuffer.allocate(HEADER).put(source).put(salt).putInt(memoryKib).putInt(iterations).putInt(parallelism).putInt(chunkSize).array();
		}

		/** The key for a passphrase backup; refuses settings a client must not accept. */
		public byte[] key(String passphrase) {
			if (source != PASSPHRASE) throw new IllegalStateException("backup is protected with the recovery key");
			return Credentials.master(passphrase, new Credentials.Params(salt, memoryKib, iterations, parallelism));
		}
	}

	public static Header passphraseHeader() {
		Credentials.Params p = Credentials.newParams();
		return new Header(PASSPHRASE, p.salt(), p.memoryKib(), p.iterations(), p.parallelism(), CHUNK);
	}

	public static Header recoveryKeyHeader() {
		return new Header(RECOVERY_KEY, new byte[16], 0, 0, 0, CHUNK);
	}

	/** Encrypts everything from in to out. */
	public static void write(Header header, byte[] key, InputStream in, OutputStream out) throws IOException {
		byte[] encoded = header.encoded();
		out.write(MAGIC);
		out.write(encoded);
		byte[] base = Kdf.sha256(Kdf.concat(MAGIC, encoded));
		byte[] current = in.readNBytes(header.chunkSize());
		int index = 0;
		while (true) {
			byte[] next = in.readNBytes(header.chunkSize());
			boolean last = next.length == 0;
			byte[] sealed = Aead.seal(key, current, aad(base, index++, last));
			out.write(ByteBuffer.allocate(4).putInt(sealed.length).array());
			out.write(sealed);
			if (last) break;
			current = next;
		}
	}

	/** Reads the header; the stream is then positioned at the first chunk. */
	public static Header readHeader(InputStream in) throws IOException, GeneralSecurityException {
		DataInputStream data = new DataInputStream(in);
		byte[] magic = new byte[MAGIC.length];
		data.readFully(magic);
		if (!Arrays.equals(magic, MAGIC)) throw new GeneralSecurityException("not a backup file");
		byte source = data.readByte();
		byte[] salt = new byte[16];
		data.readFully(salt);
		Header h = new Header(source, salt, data.readInt(), data.readInt(), data.readInt(), data.readInt());
		if ((source != PASSPHRASE && source != RECOVERY_KEY) || h.chunkSize() < 1024 || h.chunkSize() > 16 * 1024 * 1024) {
			throw new GeneralSecurityException("unknown backup settings");
		}
		return h;
	}

	/** Decrypts the chunks after the header; fails on any damage, including a missing end. */
	public static void read(Header header, byte[] key, InputStream in, OutputStream out) throws IOException, GeneralSecurityException {
		DataInputStream data = new DataInputStream(in);
		byte[] base = Kdf.sha256(Kdf.concat(MAGIC, header.encoded()));
		for (int index = 0;; index++) {
			int length;
			try {
				length = data.readInt();
			} catch (EOFException e) {
				throw new GeneralSecurityException("backup file is cut off");
			}
			if (length < 28 || length > header.chunkSize() + 28) throw new GeneralSecurityException("damaged backup file");
			byte[] sealed = new byte[length];
			data.readFully(sealed);
			byte[] plain;
			try {
				plain = Aead.open(key, sealed, aad(base, index, true));
				out.write(plain);
				if (data.read() != -1) throw new GeneralSecurityException("data after the end of the backup");
				return;
			} catch (javax.crypto.AEADBadTagException notLast) {
				out.write(Aead.open(key, sealed, aad(base, index, false)));
			}
		}
	}

	/** Convenience for small backups and tests. */
	public static byte[] encrypt(Header header, byte[] key, byte[] plaintext) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		try {
			write(header, key, new java.io.ByteArrayInputStream(plaintext), out);
		} catch (IOException e) {
			throw new IllegalStateException(e);
		}
		return out.toByteArray();
	}

	public static byte[] decrypt(byte[] file, java.util.function.Function<Header, byte[]> keyFor) throws GeneralSecurityException {
		java.io.ByteArrayInputStream in = new java.io.ByteArrayInputStream(file);
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		try {
			Header h = readHeader(in);
			read(h, keyFor.apply(h), in, out);
		} catch (IOException e) {
			throw new GeneralSecurityException("damaged backup file", e);
		}
		return out.toByteArray();
	}

	private static byte[] aad(byte[] base, int index, boolean last) {
		return ByteBuffer.allocate(base.length + 5).put(base).putInt(index).put((byte) (last ? 1 : 0)).array();
	}
}
