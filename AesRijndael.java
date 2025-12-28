import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

public class AesRijndael {

    public static final int BLOCK_SIZE = 16;
    private static final byte[] SBOX = new byte[]{(byte) 0x63, (byte) 0x7c, (byte) 0x77, (byte) 0x7b, (byte) 0xf2, (byte) 0x6b, (byte) 0x6f, (byte) 0xc5, (byte) 0x30, (byte) 0x01, (byte) 0x67, (byte) 0x2b, (byte) 0xfe, (byte) 0xd7, (byte) 0xab, (byte) 0x76, (byte) 0xca, (byte) 0x82, (byte) 0xc9, (byte) 0x7d, (byte) 0xfa, (byte) 0x59, (byte) 0x47, (byte) 0xf0, (byte) 0xad, (byte) 0xd4, (byte) 0xa2, (byte) 0xaf, (byte) 0x9c, (byte) 0xa4, (byte) 0x72, (byte) 0xc0, (byte) 0xb7, (byte) 0xfd, (byte) 0x93, (byte) 0x26, (byte) 0x36, (byte) 0x3f, (byte) 0xf7, (byte) 0xcc, (byte) 0x34, (byte) 0xa5, (byte) 0xe5, (byte) 0xf1, (byte) 0x71, (byte) 0xd8, (byte) 0x31, (byte) 0x15, (byte) 0x04, (byte) 0xc7, (byte) 0x23, (byte) 0xc3, (byte) 0x18, (byte) 0x96, (byte) 0x05, (byte) 0x9a, (byte) 0x07, (byte) 0x12, (byte) 0x80, (byte) 0xe2, (byte) 0xeb, (byte) 0x27, (byte) 0xb2, (byte) 0x75, (byte) 0x09, (byte) 0x83, (byte) 0x2c, (byte) 0x1a, (byte) 0x1b, (byte) 0x6e, (byte) 0x5a, (byte) 0xa0, (byte) 0x52, (byte) 0x3b, (byte) 0xd6, (byte) 0xb3, (byte) 0x29, (byte) 0xe3, (byte) 0x2f, (byte) 0x84, (byte) 0x53, (byte) 0xd1, (byte) 0x00, (byte) 0xed, (byte) 0x20, (byte) 0xfc, (byte) 0xb1, (byte) 0x5b, (byte) 0x6a, (byte) 0xcb, (byte) 0xbe, (byte) 0x39, (byte) 0x4a, (byte) 0x4c, (byte) 0x58, (byte) 0xcf, (byte) 0xd0, (byte) 0xef, (byte) 0xaa, (byte) 0xfb, (byte) 0x43, (byte) 0x4d, (byte) 0x33, (byte) 0x85, (byte) 0x45, (byte) 0xf9, (byte) 0x02, (byte) 0x7f, (byte) 0x50, (byte) 0x3c, (byte) 0x9f, (byte) 0xa8, (byte) 0x51, (byte) 0xa3, (byte) 0x40, (byte) 0x8f, (byte) 0x92, (byte) 0x9d, (byte) 0x38, (byte) 0xf5, (byte) 0xbc, (byte) 0xb6, (byte) 0xda, (byte) 0x21, (byte) 0x10, (byte) 0xff, (byte) 0xf3, (byte) 0xd2, (byte) 0xcd, (byte) 0x0c, (byte) 0x13, (byte) 0xec, (byte) 0x5f, (byte) 0x97, (byte) 0x44, (byte) 0x17, (byte) 0xc4, (byte) 0xa7, (byte) 0x7e, (byte) 0x3d, (byte) 0x64, (byte) 0x5d, (byte) 0x19, (byte) 0x73, (byte) 0x60, (byte) 0x81, (byte) 0x4f, (byte) 0xdc, (byte) 0x22, (byte) 0x2a, (byte) 0x90, (byte) 0x88, (byte) 0x46, (byte) 0xee, (byte) 0xb8, (byte) 0x14, (byte) 0xde, (byte) 0x5e, (byte) 0x0b, (byte) 0xdb, (byte) 0xe0, (byte) 0x32, (byte) 0x3a, (byte) 0x0a, (byte) 0x49, (byte) 0x06, (byte) 0x24, (byte) 0x5c, (byte) 0xc2, (byte) 0xd3, (byte) 0xac, (byte) 0x62, (byte) 0x91, (byte) 0x95, (byte) 0xe4, (byte) 0x79, (byte) 0xe7, (byte) 0xc8, (byte) 0x37, (byte) 0x6d, (byte) 0x8d, (byte) 0xd5, (byte) 0x4e, (byte) 0xa9, (byte) 0x6c, (byte) 0x56, (byte) 0xf4, (byte) 0xea, (byte) 0x65, (byte) 0x7a, (byte) 0xae, (byte) 0x08, (byte) 0xba, (byte) 0x78, (byte) 0x25, (byte) 0x2e, (byte) 0x1c, (byte) 0xa6, (byte) 0xb4, (byte) 0xc6, (byte) 0xe8, (byte) 0xdd, (byte) 0x74, (byte) 0x1f, (byte) 0x4b, (byte) 0xbd, (byte) 0x8b, (byte) 0x8a, (byte) 0x70, (byte) 0x3e, (byte) 0xb5, (byte) 0x66, (byte) 0x48, (byte) 0x03, (byte) 0xf6, (byte) 0x0e, (byte) 0x61, (byte) 0x35, (byte) 0x57, (byte) 0xb9, (byte) 0x86, (byte) 0xc1, (byte) 0x1d, (byte) 0x9e, (byte) 0xe1, (byte) 0xf8, (byte) 0x98, (byte) 0x11, (byte) 0x69, (byte) 0xd9, (byte) 0x8e, (byte) 0x94, (byte) 0x9b, (byte) 0x1e, (byte) 0x87, (byte) 0xe9, (byte) 0xce, (byte) 0x55, (byte) 0x28, (byte) 0xdf, (byte) 0x8c, (byte) 0xa1, (byte) 0x89, (byte) 0x0d, (byte) 0xbf, (byte) 0xe6, (byte) 0x42, (byte) 0x68, (byte) 0x41, (byte) 0x99, (byte) 0x2d, (byte) 0x0f, (byte) 0xb0, (byte) 0x54, (byte) 0xbb, (byte) 0x16};

    private static final byte[] INV_SBOX = buildInvSBox();
    private static final int[] RCON = new int[]{0x00000000, 0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000, 0x80000000, 0x1b000000, 0x36000000};

    private final int Nb = 4;
    private final int Nk;
    private final int Nr;
    private final int[] roundKeys;

    public AesRijndael(byte[] key) {
        if (key == null) throw new IllegalArgumentException("Key is null");
        if (!(key.length == 16 || key.length == 24 || key.length == 32))
            throw new IllegalArgumentException("Key must be 16/24/32 bytes");
        this.Nk = key.length / 4;
        if (Nk == 4) this.Nr = 10;
        else if (Nk == 6) this.Nr = 12;
        else this.Nr = 14;
        this.roundKeys = expandKey(key);
    }

    private static byte[] buildInvSBox() {
        byte[] inv = new byte[256];
        for (int i = 0; i < 256; i++) inv[SBOX[i] & 0xFF] = (byte) i;
        return inv;
    }

    private static int packBE(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16) | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    private static void unpackBE(int w, byte[] b, int off) {
        b[off] = (byte) ((w >>> 24) & 0xFF);
        b[off + 1] = (byte) ((w >>> 16) & 0xFF);
        b[off + 2] = (byte) ((w >>> 8) & 0xFF);
        b[off + 3] = (byte) (w & 0xFF);
    }

    private static int subWord(int w) {
        int b0 = SBOX[(w >>> 24) & 0xFF] & 0xFF;
        int b1 = SBOX[(w >>> 16) & 0xFF] & 0xFF;
        int b2 = SBOX[(w >>> 8) & 0xFF] & 0xFF;
        int b3 = SBOX[w & 0xFF] & 0xFF;
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
    }

    private static int mul(int a, int b) {
        int aa = a & 0xFF;
        int bb = b & 0xFF;
        int res = 0;
        for (int i = 0; i < 8; i++) {
            if ((bb & 1) != 0) res ^= aa;
            int hi = aa & 0x80;
            aa = (aa << 1) & 0xFF;
            if (hi != 0) aa ^= 0x1b;
            bb >>>= 1;
        }
        return res;
    }

    private int[] expandKey(byte[] key) {
        int words = Nb * (Nr + 1);
        int[] w = new int[words];
        for (int i = 0; i < Nk; i++) w[i] = packBE(key, i * 4);
        for (int i = Nk; i < words; i++) {
            int temp = w[i - 1];
            if (i % Nk == 0) {
                temp = subWord(Integer.rotateLeft(temp, 8)) ^ RCON[i / Nk];
            } else if (Nk > 6 && (i % Nk == 4)) {
                temp = subWord(temp);
            }
            w[i] = w[i - Nk] ^ temp;
        }
        return w;
    }

    private void subBytes(byte[] s) {
        for (int i = 0; i < 16; i++) s[i] = SBOX[s[i] & 0xFF];
    }

    private void shiftRows(byte[] s) {
        byte[] tmp = Arrays.copyOf(s, 16);
        for (int r = 0; r < 4; r++) {
            for (int c = 0; c < 4; c++) {
                s[r + 4 * c] = tmp[r + 4 * ((c + r) % 4)];
            }
        }
    }

    private void mixColumns(byte[] s) {
        for (int c = 0; c < 4; c++) {
            int i = 4 * c;
            int a0 = s[i] & 0xFF;
            int a1 = s[i + 1] & 0xFF;
            int a2 = s[i + 2] & 0xFF;
            int a3 = s[i + 3] & 0xFF;
            int r0 = (mul(0x02, a0) ^ mul(0x03, a1) ^ a2 ^ a3) & 0xFF;
            int r1 = (a0 ^ mul(0x02, a1) ^ mul(0x03, a2) ^ a3) & 0xFF;
            int r2 = (a0 ^ a1 ^ mul(0x02, a2) ^ mul(0x03, a3)) & 0xFF;
            int r3 = (mul(0x03, a0) ^ a1 ^ a2 ^ mul(0x02, a3)) & 0xFF;
            s[i] = (byte) r0;
            s[i + 1] = (byte) r1;
            s[i + 2] = (byte) r2;
            s[i + 3] = (byte) r3;
        }
    }

    private void addRoundKey(byte[] state, int round) {
        int wOff = round * Nb;
        byte[] rk = new byte[16];
        for (int i = 0; i < 4; i++) unpackBE(roundKeys[wOff + i], rk, 4 * i);
        for (int i = 0; i < 16; i++) state[i] ^= rk[i];
    }

    public void encryptBlock(byte[] in, int inOff, byte[] out, int outOff) {
        byte[] state = new byte[16];
        System.arraycopy(in, inOff, state, 0, 16);
        addRoundKey(state, 0);
        for (int round = 1; round < Nr; round++) {
            subBytes(state);
            shiftRows(state);
            mixColumns(state);
            addRoundKey(state, round);
        }
        subBytes(state);
        shiftRows(state);
        addRoundKey(state, Nr);
        System.arraycopy(state, 0, out, outOff, 16);
    }

    private void invSubBytes(byte[] s) {
        for (int i = 0; i < 16; i++) s[i] = INV_SBOX[s[i] & 0xFF];
    }

    private void invShiftRows(byte[] s) {
        byte[] tmp = Arrays.copyOf(s, 16);
        for (int r = 0; r < 4; r++) {
            for (int c = 0; c < 4; c++) {
                s[r + 4 * c] = tmp[r + 4 * ((c - r + 4) % 4)];
            }
        }
    }

    private void invMixColumns(byte[] s) {
        for (int c = 0; c < 4; c++) {
            int i = 4 * c;
            int a0 = s[i] & 0xFF;
            int a1 = s[i + 1] & 0xFF;
            int a2 = s[i + 2] & 0xFF;
            int a3 = s[i + 3] & 0xFF;
            int r0 = (mul(0x0e, a0) ^ mul(0x0b, a1) ^ mul(0x0d, a2) ^ mul(0x09, a3)) & 0xFF;
            int r1 = (mul(0x09, a0) ^ mul(0x0e, a1) ^ mul(0x0b, a2) ^ mul(0x0d, a3)) & 0xFF;
            int r2 = (mul(0x0d, a0) ^ mul(0x09, a1) ^ mul(0x0e, a2) ^ mul(0x0b, a3)) & 0xFF;
            int r3 = (mul(0x0b, a0) ^ mul(0x0d, a1) ^ mul(0x09, a2) ^ mul(0x0e, a3)) & 0xFF;
            s[i] = (byte) r0;
            s[i + 1] = (byte) r1;
            s[i + 2] = (byte) r2;
            s[i + 3] = (byte) r3;
        }
    }

    public void decryptBlock(byte[] in, int inOff, byte[] out, int outOff) {
        byte[] state = new byte[16];
        System.arraycopy(in, inOff, state, 0, 16);
        addRoundKey(state, Nr);
        for (int round = Nr - 1; round >= 1; round--) {
            invShiftRows(state);
            invSubBytes(state);
            addRoundKey(state, round);
            invMixColumns(state);
        }
        invShiftRows(state);
        invSubBytes(state);
        addRoundKey(state, 0);
        System.arraycopy(state, 0, out, outOff, 16);
    }

    private static void xorBlock(byte[] a, byte[] b, byte[] out, int bOff) {
        for (int i = 0; i < 16; i++) out[i] = (byte) (a[i] ^ b[bOff + i]);
    }

    private static void xorInPlace(byte[] a, byte[] b) {
        for (int i = 0; i < a.length; i++) a[i] ^= b[i];
    }

    private static void incCounter(byte[] counter) {
        for (int i = 15; i >= 0; i--) {
            int v = (counter[i] & 0xFF) + 1;
            counter[i] = (byte) v;
            if ((v & 0x100) == 0) break;
        }
    }

    public byte[] encryptCtr(byte[] plaintext, byte[] iv) {
        if (iv.length != BLOCK_SIZE) throw new IllegalArgumentException("IV must be 16 bytes");
        byte[] out = new byte[plaintext.length];
        byte[] counter = Arrays.copyOf(iv, BLOCK_SIZE);
        byte[] keystream = new byte[BLOCK_SIZE];
        int off = 0;
        while (off < plaintext.length) {
            encryptBlock(counter, 0, keystream, 0);
            int chunk = Math.min(BLOCK_SIZE, plaintext.length - off);
            for (int i = 0; i < chunk; i++) out[off + i] = (byte) (plaintext[off + i] ^ keystream[i]);
            off += chunk;
            incCounter(counter);
        }
        return out;
    }

    public byte[] encryptOfb(byte[] plaintext, byte[] iv) {
        if (iv.length != BLOCK_SIZE) throw new IllegalArgumentException("IV must be 16 bytes");
        byte[] out = new byte[plaintext.length];
        byte[] feedback = Arrays.copyOf(iv, BLOCK_SIZE);
        byte[] outblock = new byte[BLOCK_SIZE];
        int off = 0;
        while (off < plaintext.length) {
            encryptBlock(feedback, 0, outblock, 0);
            int chunk = Math.min(BLOCK_SIZE, plaintext.length - off);
            for (int i = 0; i < chunk; i++) out[off + i] = (byte) (plaintext[off + i] ^ outblock[i]);
            System.arraycopy(outblock, 0, feedback, 0, BLOCK_SIZE);
            off += chunk;
        }
        return out;
    }

    public byte[] encryptCfb(byte[] plaintext, byte[] iv) {
        if (iv.length != BLOCK_SIZE) throw new IllegalArgumentException("IV must be 16 bytes");
        byte[] out = new byte[plaintext.length];
        byte[] shift = Arrays.copyOf(iv, BLOCK_SIZE);
        byte[] ks = new byte[BLOCK_SIZE];
        int off = 0;
        while (off < plaintext.length) {
            encryptBlock(shift, 0, ks, 0);
            int chunk = Math.min(BLOCK_SIZE, plaintext.length - off);
            for (int i = 0; i < chunk; i++) out[off + i] = (byte) (plaintext[off + i] ^ ks[i]);
            Arrays.fill(shift, (byte) 0);
            System.arraycopy(out, off, shift, 0, chunk);
            off += chunk;
        }
        return out;
    }

    public byte[] decryptCfb(byte[] cipher, byte[] iv) {
        byte[] out = new byte[cipher.length];
        byte[] shift = Arrays.copyOf(iv, BLOCK_SIZE);
        byte[] ks = new byte[BLOCK_SIZE];
        int off = 0;
        while (off < cipher.length) {
            encryptBlock(shift, 0, ks, 0);
            int chunk = Math.min(BLOCK_SIZE, cipher.length - off);
            for (int i = 0; i < chunk; i++) out[off + i] = (byte) (cipher[off + i] ^ ks[i]);
            // update shift with ciphertext block
            Arrays.fill(shift, (byte) 0);
            System.arraycopy(cipher, off, shift, 0, chunk);
            off += chunk;
        }
        return out;
    }

    public byte[] encryptCbc(byte[] plaintext, byte[] iv) {
        byte[] data = pkcs7Pad(plaintext, BLOCK_SIZE);
        byte[] out = new byte[data.length];
        byte[] prev = Arrays.copyOf(iv, BLOCK_SIZE);
        byte[] block = new byte[BLOCK_SIZE];
        for (int off = 0; off < data.length; off += BLOCK_SIZE) {
            xorBlock(prev, data, block, off);
            encryptBlock(block, 0, out, off);
            System.arraycopy(out, off, prev, 0, BLOCK_SIZE);
        }
        return out;
    }

    public byte[] decryptCbc(byte[] cipher, byte[] iv) throws IllegalArgumentException {
        if ((cipher.length % BLOCK_SIZE) != 0) throw new IllegalArgumentException("Invalid CBC ciphertext length");
        byte[] out = new byte[cipher.length];
        byte[] prev = Arrays.copyOf(iv, BLOCK_SIZE);
        byte[] decBlock = new byte[BLOCK_SIZE];
        for (int off = 0; off < cipher.length; off += BLOCK_SIZE) {
            decryptBlock(cipher, off, decBlock, 0);
            for (int i = 0; i < BLOCK_SIZE; i++) out[off + i] = (byte) (decBlock[i] ^ prev[i]);
            System.arraycopy(cipher, off, prev, 0, BLOCK_SIZE);
        }
        return pkcs7Unpad(out);
    }

    public static byte[] pkcs7Pad(byte[] data, int blockSize) {
        int pad = blockSize - (data.length % blockSize);
        if (pad == 0) pad = blockSize;
        byte[] out = Arrays.copyOf(data, data.length + pad);
        for (int i = data.length; i < out.length; i++) out[i] = (byte) pad;
        return out;
    }

    public static byte[] pkcs7Unpad(byte[] data) {
        if (data.length == 0 || (data.length % BLOCK_SIZE) != 0)
            throw new IllegalArgumentException("Invalid padded data length");
        int pad = data[data.length - 1] & 0xFF;
        if (pad <= 0 || pad > BLOCK_SIZE) throw new IllegalArgumentException("Invalid padding");
        for (int i = data.length - pad; i < data.length; i++) {
            if ((data[i] & 0xFF) != pad) throw new IllegalArgumentException("Invalid padding bytes");
        }
        return Arrays.copyOf(data, data.length - pad);
    }

    public static byte[] pbkdf2(char[] password, byte[] salt, int iterations, int keyBytes) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, keyBytes * 8);
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecretKey sk = skf.generateSecret(spec);
        return sk.getEncoded();
    }

    public static byte[] buildHeader(byte version, byte mode, int keySize, byte[] salt, byte[] iv, byte[] metadataJson) throws IOException {
        ByteArrayOutputStream bout = new ByteArrayOutputStream();
        bout.write(new byte[]{'R', 'J', 'N', 'D'}); // magic
        bout.write(version);
        bout.write(mode);
        bout.write((byte) keySize);
        bout.write((byte) (salt == null ? 0 : salt.length));
        bout.write((byte) (iv == null ? 0 : iv.length));
        int metaLen = metadataJson == null ? 0 : metadataJson.length;
        bout.write(new byte[]{(byte) ((metaLen >>> 24) & 0xFF), (byte) ((metaLen >>> 16) & 0xFF), (byte) ((metaLen >>> 8) & 0xFF), (byte) (metaLen & 0xFF)});
        if (salt != null) bout.write(salt);
        if (iv != null) bout.write(iv);
        if (metadataJson != null) bout.write(metadataJson);
        return bout.toByteArray();
    }

    public static class ParsedHeader {
        public byte version;
        public byte mode;
        public int keySize;
        public byte[] salt;
        public byte[] iv;
        public byte[] metadataJson;
        public int headerLen;
    }

    public static ParsedHeader parseHeader(byte[] raw) throws IOException {
        if (raw.length < 12) throw new IOException("Input too short");
        if (raw[0] != 'R' || raw[1] != 'J' || raw[2] != 'N' || raw[3] != 'D') throw new IOException("Bad magic");
        ParsedHeader ph = new ParsedHeader();
        ph.version = raw[4];
        ph.mode = raw[5];
        ph.keySize = raw[6] & 0xFF;
        int saltLen = raw[7] & 0xFF;
        int ivLen = raw[8] & 0xFF;
        int metaLen = ((raw[9] & 0xFF) << 24) | ((raw[10] & 0xFF) << 16) | ((raw[11] & 0xFF) << 8) | (raw[12] & 0xFF);
        int off = 13;
        if (saltLen > 0) {
            ph.salt = Arrays.copyOfRange(raw, off, off + saltLen);
            off += saltLen;
        } else ph.salt = null;
        if (ivLen > 0) {
            ph.iv = Arrays.copyOfRange(raw, off, off + ivLen);
            off += ivLen;
        } else ph.iv = null;
        if (metaLen > 0) {
            ph.metadataJson = Arrays.copyOfRange(raw, off, off + metaLen);
            off += metaLen;
        } else ph.metadataJson = null;
        ph.headerLen = off;
        return ph;
    }

    public static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] d = md.digest(data);
        StringBuilder sb = new StringBuilder();
        for (byte b : d) sb.append(String.format("%02x", b & 0xFF));
        return sb.toString();
    }

    public static Path zipDirectory(Path sourceDir) throws IOException {
        Path temp = Files.createTempFile("aes_archive_", ".zip");
        try (ZipOutputStream zs = new ZipOutputStream(Files.newOutputStream(temp))) {
            Files.walk(sourceDir).filter(p -> !Files.isDirectory(p)).forEach(p -> {
                ZipEntry ze = new ZipEntry(sourceDir.relativize(p).toString().replace("\\", "/"));
                try {
                    zs.putNextEntry(ze);
                    Files.copy(p, zs);
                    zs.closeEntry();
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
        }
        return temp;
    }

    public static byte[] encryptFileWithHeader(Path inPath, Path outPath, byte mode, byte[] providedKey, byte[] saltForKdf, int keySizeBytes, boolean isDirectory, int pbkdf2Iterations, char[] password) throws Exception {
        byte[] plaintext;
        if (isDirectory) {
            Path zip = zipDirectory(inPath);
            plaintext = Files.readAllBytes(zip);
            Files.deleteIfExists(zip);
        } else {
            plaintext = Files.readAllBytes(inPath);
        }
        String sha = sha256Hex(plaintext);
        byte[] key;
        if (password != null) {
            if (saltForKdf == null) throw new IllegalArgumentException("Salt required for password derivation");
            key = pbkdf2(password, saltForKdf, pbkdf2Iterations, keySizeBytes);
        } else {
            if (providedKey != null) {
                key = providedKey;
            } else {
                key = new byte[keySizeBytes];
                new SecureRandom().nextBytes(key);
            }
        }
        AesRijndael core = new AesRijndael(key);
        byte[] iv = new byte[BLOCK_SIZE];
        new SecureRandom().nextBytes(iv);

        String meta = "{\"originalName\":\"" + inPath.getFileName().toString() + "\"," + "\"isArchive\":" + isDirectory + "," + "\"sha256\":\"" + sha + "\"}";
        byte[] metaBytes = meta.getBytes(StandardCharsets.UTF_8);

        byte[] ciphertext;
        switch (mode) {
            case 0:
                ciphertext = core.encryptCtr(plaintext, iv);
                break;
            case 1:
                ciphertext = core.encryptCfb(plaintext, iv);
                break;
            case 2:
                ciphertext = core.encryptOfb(plaintext, iv);
                break;
            case 3:
                ciphertext = core.encryptCbc(plaintext, iv);
                break;
            default:
                throw new IllegalArgumentException("Unknown mode");
        }

        byte[] header = buildHeader((byte) 1, mode, key.length, saltForKdf, iv, metaBytes);
        ByteArrayOutputStream bout = new ByteArrayOutputStream();
        bout.write(header);
        bout.write(ciphertext);
        Files.write(outPath, bout.toByteArray());
        if (providedKey == null && password == null) return key;
        return null;
    }

    public static DecryptResult decryptFileWithHeader(Path inPath, Path outPath, char[] password, byte[] providedKey, int pbkdf2Iterations) throws Exception {
        byte[] raw = Files.readAllBytes(inPath);
        ParsedHeader ph = parseHeader(raw);
        int headerLen = ph.headerLen;
        byte[] ciphertext = Arrays.copyOfRange(raw, headerLen, raw.length);
        byte[] key;
        if (password != null) {
            if (ph.salt == null) throw new IllegalArgumentException("No salt in file for password derivation");
            key = pbkdf2(password, ph.salt, pbkdf2Iterations, ph.keySize);
        } else {
            if (providedKey == null) throw new IllegalArgumentException("Key required for decryption");
            key = providedKey;
            if (key.length != ph.keySize) throw new IllegalArgumentException("Key length mismatch");
        }
        AesRijndael core = new AesRijndael(key);
        byte[] plain;
        switch (ph.mode) {
            case 0:
                plain = core.encryptCtr(ciphertext, ph.iv);
                break;
            case 1:
                plain = core.decryptCfb(ciphertext, ph.iv);
                break;
            case 2:
                plain = core.encryptOfb(ciphertext, ph.iv);
                break;
            case 3:
                plain = core.decryptCbc(ciphertext, ph.iv);
                break;
            default:
                throw new IllegalArgumentException("Unknown mode in file");
        }
        String shaActual = sha256Hex(plain);
        String shaExpected = null;
        boolean isArchive = false;
        String originalName = null;
        if (ph.metadataJson != null) {
            String meta = new String(ph.metadataJson, StandardCharsets.UTF_8);
            shaExpected = extractJsonValue(meta, "sha256");
            originalName = extractJsonValue(meta, "originalName");
            isArchive = "true".equalsIgnoreCase(extractJsonValue(meta, "isArchive"));
        }
        boolean ok = (shaExpected == null) || shaExpected.equalsIgnoreCase(shaActual);

        Path finalOut = outPath;

        if (isArchive) {
            Path targetDir;
            if (outPath == null) {
                targetDir = Files.createTempDirectory("aes_unzip_");
            } else if (Files.exists(outPath) && Files.isDirectory(outPath)) {
                targetDir = outPath;
            } else {
                Path parent = outPath == null ? Paths.get(".") : outPath.getParent();
                if (parent == null) parent = Paths.get(".");
                String dirName = (originalName != null && !originalName.isEmpty())
                        ? originalName
                        : (outPath != null && outPath.getFileName() != null ? outPath.getFileName().toString() : "unzipped");
                targetDir = parent.resolve(dirName);
            }

            if (!Files.exists(targetDir)) Files.createDirectories(targetDir);


            try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(plain))) {
                ZipEntry ze;
                while ((ze = zis.getNextEntry()) != null) {
                    Path entryPath = targetDir.resolve(ze.getName()).normalize();
                    if (!entryPath.startsWith(targetDir.normalize())) {
                        throw new IOException("Bad zip entry (Zip Slip): " + ze.getName());
                    }
                    if (ze.isDirectory()) {
                        Files.createDirectories(entryPath);
                    } else {
                        Path parentDir = entryPath.getParent();
                        if (parentDir != null && !Files.exists(parentDir)) Files.createDirectories(parentDir);
                        Files.copy(zis, entryPath, StandardCopyOption.REPLACE_EXISTING);
                    }
                    zis.closeEntry();
                }
            }

            finalOut = targetDir;
        } else {
            if (outPath == null) {
                if (originalName != null && !originalName.isEmpty()) {
                    finalOut = Paths.get(originalName);
                } else {
                    finalOut = Files.createTempFile("aes_out_", null);
                }
            } else {
                finalOut = outPath;
            }
            Files.write(finalOut, plain);
        }

        return new DecryptResult(ok, shaActual, shaExpected, isArchive, originalName);
    }

    private static String extractJsonValue(String json, String key) {
        String q = "\"" + key + "\":";
        int i = json.indexOf(q);
        if (i < 0) return null;
        int start = i + q.length();
        while (start < json.length() && Character.isWhitespace(json.charAt(start))) start++;
        if (start >= json.length()) return null;
        char c = json.charAt(start);
        if (c == '\"') {
            int end = json.indexOf('"', start + 1);
            if (end < 0) return null;
            return json.substring(start + 1, end);
        } else {
            int end = start;
            while (end < json.length() && (Character.isLetterOrDigit(json.charAt(end)) || json.charAt(end) == '.' || json.charAt(end) == '-'))
                end++;
            return json.substring(start, end);
        }
    }

    public static class DecryptResult {
        public final boolean integrityOk;
        public final String actualSha;
        public final String expectedSha;
        public final boolean isArchive;
        public final String originalName;

        public DecryptResult(boolean ok, String actual, String expected, boolean isArchive, String originalName) {
            this.integrityOk = ok;
            this.actualSha = actual;
            this.expectedSha = expected;
            this.isArchive = isArchive;
            this.originalName = originalName;
        }
    }

    public static boolean selfTest() {
        try {
            byte[] key = hexToBytes("000102030405060708090a0b0c0d0e0f");
            byte[] pt = hexToBytes("00112233445566778899aabbccddeeff");
            byte[] expected = hexToBytes("69c4e0d86a7b0430d8cdb78070b4c55a");
            AesRijndael core = new AesRijndael(key);
            byte[] out = new byte[16];
            core.encryptBlock(pt, 0, out, 0);
            return Arrays.equals(out, expected);
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] hexToBytes(String s) {
        int n = s.length();
        byte[] b = new byte[n / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return b;
    }
}
