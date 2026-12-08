package com.blackcore.appsecsweep.crypto;

import com.blackcore.appsecsweep.util.Json;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.util.*;

/**
 * JWE compacto (RFC 7516) solo con JCA, sin dependencias.
 * alg: RSA-OAEP-256 (RSA/ECB/OAEPWithSHA-256AndMGF1Padding, MGF1 con SHA-256) o dir. No se usa RSA-OAEP (SHA-1) ni RSA1_5.
 * enc: A256GCM (esquema del gatekeeper); también A128GCM, A192GCM y A*CBC-HS* para pruebas de enc no configurado.
 * Esquema híbrido del gatekeeper: {@link #encryptDir} / {@link #decryptDir} con {"alg":"dir","enc":"A256GCM"},
 * la llave AES de la sesión como CEK y el MISMO IV que viaja en x-iv.
 */
public final class Jwe {
    private Jwe() {}

    private static final SecureRandom RNG = new SecureRandom();
    private static final Base64.Encoder B64E = Base64.getUrlEncoder().withoutPadding();
    /** Encabezado del esquema del gatekeeper (orden fijo: alg, enc). */
    public static final String DIR_ALG = "dir";
    public static final String DIR_ENC = "A256GCM";
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BYTES = 16;

    /** Parámetros de cifrado. */
    public static final class Params {
        public String alg = "RSA-OAEP-256";
        public String enc = "A256GCM";
        public String kid;
        public String cty;
        public Map<String, Object> extraHeader = new LinkedHashMap<>();
        public PublicKey publicKey;
        public PrivateKey privateKey;
        /** Llave simétrica para alg=dir. */
        public byte[] sharedSecret;
    }

    public static boolean looksLikeJwe(String s) {
        if (s == null) return false;
        String t = s.trim();
        if (t.startsWith("\"") && t.endsWith("\"") && t.length() > 2) t = t.substring(1, t.length() - 1);
        String[] p = t.split("\\.", -1);
        if (p.length != 5 || p[0].length() < 10) return false;
        try {
            String h = new String(B64.dec(p[0]), StandardCharsets.UTF_8);
            return h.contains("\"enc\"");
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> header(String compact) {
        String[] p = strip(compact).split("\\.", -1);
        return (Map<String, Object>) Json.parse(new String(B64.dec(p[0]), StandardCharsets.UTF_8));
    }

    public static String encrypt(String plaintext, Params prm) throws GeneralSecurityException {
        return encrypt(plaintext.getBytes(StandardCharsets.UTF_8), prm, null);
    }

    /** Cifra con un encabezado opcional distinto (para pruebas de manipulación). */
    public static String encrypt(byte[] plaintext, Params prm, Map<String, Object> headerOverride) throws GeneralSecurityException {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("alg", prm.alg);
        h.put("enc", prm.enc);
        if (prm.kid != null && !prm.kid.isBlank()) h.put("kid", prm.kid);
        if (prm.cty != null && !prm.cty.isBlank()) h.put("cty", prm.cty);
        h.putAll(prm.extraHeader);
        if (headerOverride != null) h.putAll(headerOverride);

        String alg = String.valueOf(prm.alg);
        String enc = String.valueOf(prm.enc);
        byte[] cek;
        byte[] encryptedKey;
        if ("dir".equals(alg)) {
            if (prm.sharedSecret == null) throw new GeneralSecurityException("alg=dir requiere secretoCompartido");
            cek = prm.sharedSecret;
            encryptedKey = new byte[0];
        } else {
            if (prm.publicKey == null) throw new GeneralSecurityException("No hay llave pública para cifrar");
            cek = new byte[cekLength(enc)];
            RNG.nextBytes(cek);
            encryptedKey = wrapKey(alg, cek, prm.publicKey);
        }

        String protectedB64 = B64E.encodeToString(Json.write(h).getBytes(StandardCharsets.UTF_8));
        byte[] aad = protectedB64.getBytes(StandardCharsets.US_ASCII);
        byte[][] ivCtTag = contentEncrypt(enc, cek, plaintext, aad);
        return protectedB64 + "." + B64E.encodeToString(encryptedKey) + "." + B64E.encodeToString(ivCtTag[0])
                + "." + B64E.encodeToString(ivCtTag[1]) + "." + B64E.encodeToString(ivCtTag[2]);
    }

    public static String decrypt(String compact, Params prm) throws GeneralSecurityException {
        String[] p = strip(compact).split("\\.", -1);
        if (p.length != 5) throw new GeneralSecurityException("No es un JWE compacto (5 partes)");
        Map<String, Object> h = header(compact);
        String alg = String.valueOf(h.get("alg"));
        String enc = String.valueOf(h.get("enc"));
        byte[] cek;
        if ("dir".equals(alg)) {
            if (prm.sharedSecret == null) throw new GeneralSecurityException("alg=dir requiere secretoCompartido");
            cek = prm.sharedSecret;
        } else {
            if (prm.privateKey == null) throw new GeneralSecurityException("No hay llave privada para descifrar");
            cek = unwrapKey(alg, B64.dec(p[1]), prm.privateKey);
        }
        byte[] aad = p[0].getBytes(StandardCharsets.US_ASCII);
        byte[] pt = contentDecrypt(enc, cek, B64.dec(p[2]), B64.dec(p[3]), B64.dec(p[4]), aad);
        return new String(pt, StandardCharsets.UTF_8);
    }

    private static String strip(String s) {
        String t = s.trim();
        if (t.startsWith("\"") && t.endsWith("\"")) t = t.substring(1, t.length() - 1);
        return t;
    }

    // ---- Envoltura de la llave de contenido (CEK) ----

    /** Único algoritmo de envoltura soportado. */
    public static final String RSA_OAEP_256 = "RSA-OAEP-256";
    /** Transformación JCA con MGF1 SHA-256 explícito (el proveedor usa MGF1 SHA-1 si no se indica). */
    public static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec OAEP_256 =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    /** RSA-OAEP-256 (SHA-256 + MGF1 SHA-256). Cualquier otro algoritmo se rechaza. */
    public static byte[] rsaOaep256(int mode, Key key, byte[] in) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance(RSA_TRANSFORMATION);
        c.init(mode, key, OAEP_256);
        return c.doFinal(in);
    }

    static void requireOaep256(String alg) throws GeneralSecurityException {
        if (!RSA_OAEP_256.equals(alg))
            throw new GeneralSecurityException("alg no soportado: " + alg + " (solo " + RSA_OAEP_256 + " o dir)");
    }

    private static byte[] wrapKey(String alg, byte[] cek, PublicKey pub) throws GeneralSecurityException {
        requireOaep256(alg);
        return rsaOaep256(Cipher.ENCRYPT_MODE, pub, cek);
    }

    private static byte[] unwrapKey(String alg, byte[] ek, PrivateKey priv) throws GeneralSecurityException {
        requireOaep256(alg);
        return rsaOaep256(Cipher.DECRYPT_MODE, priv, ek);
    }

    // ---- Cifrado de contenido ----

    static int cekLength(String enc) throws GeneralSecurityException {
        switch (enc) {
            case "A128GCM": return 16;
            case "A192GCM": return 24;
            case "A256GCM": return 32;
            case "A128CBC-HS256": return 32;
            case "A192CBC-HS384": return 48;
            case "A256CBC-HS512": return 64;
            default: throw new GeneralSecurityException("enc no soportado: " + enc);
        }
    }

    /** Devuelve {iv, ciphertext, tag}. */
    private static byte[][] contentEncrypt(String enc, byte[] cek, byte[] pt, byte[] aad) throws GeneralSecurityException {
        if (enc.endsWith("GCM")) {
            byte[] iv = new byte[12];
            RNG.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(aad);
            byte[] out = c.doFinal(pt);
            return new byte[][]{iv, Arrays.copyOf(out, out.length - 16), Arrays.copyOfRange(out, out.length - 16, out.length)};
        }
        int half = cek.length / 2;
        byte[] macKey = Arrays.copyOf(cek, half);
        byte[] encKey = Arrays.copyOfRange(cek, half, cek.length);
        byte[] iv = new byte[16];
        RNG.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"), new IvParameterSpec(iv));
        byte[] ct = c.doFinal(pt);
        return new byte[][]{iv, ct, cbcTag(enc, macKey, aad, iv, ct)};
    }

    private static byte[] contentDecrypt(String enc, byte[] cek, byte[] iv, byte[] ct, byte[] tag, byte[] aad) throws GeneralSecurityException {
        if (cek.length != cekLength(enc)) throw new GeneralSecurityException("Longitud de CEK incorrecta para " + enc);
        if (enc.endsWith("GCM")) {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(aad);
            byte[] in = new byte[ct.length + tag.length];
            System.arraycopy(ct, 0, in, 0, ct.length);
            System.arraycopy(tag, 0, in, ct.length, tag.length);
            return c.doFinal(in);
        }
        int half = cek.length / 2;
        byte[] macKey = Arrays.copyOf(cek, half);
        byte[] encKey = Arrays.copyOfRange(cek, half, cek.length);
        if (!MessageDigest.isEqual(tag, cbcTag(enc, macKey, aad, iv, ct)))
            throw new GeneralSecurityException("Tag de autenticación inválido");
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey, "AES"), new IvParameterSpec(iv));
        return c.doFinal(ct);
    }

    private static byte[] cbcTag(String enc, byte[] macKey, byte[] aad, byte[] iv, byte[] ct) throws GeneralSecurityException {
        String hmac = enc.endsWith("HS256") ? "HmacSHA256" : enc.endsWith("HS384") ? "HmacSHA384" : "HmacSHA512";
        Mac mac = Mac.getInstance(hmac);
        mac.init(new SecretKeySpec(macKey, hmac));
        mac.update(aad);
        mac.update(iv);
        mac.update(ct);
        mac.update(ByteBuffer.allocate(8).putLong((long) aad.length * 8).array());
        return Arrays.copyOf(mac.doFinal(), macKey.length);
    }

    // ======================================================================
    // Esquema del gatekeeper: JWE dir / A256GCM con IV explícito (= x-iv)
    // ======================================================================

    /** Partes de un JWE compacto, decodificadas. */
    public record Parts(String protectedB64, Map<String, Object> header, byte[] encryptedKey, byte[] iv, byte[] ciphertext, byte[] tag) {}

    @SuppressWarnings("unchecked")
    public static Parts parts(String compact) throws GeneralSecurityException {
        String[] p = strip(compact).split("\\.", -1);
        if (p.length != 5) throw new GeneralSecurityException("No es un JWE compacto: tiene " + p.length + " partes (se esperan 5)");
        try {
            Map<String, Object> h = (Map<String, Object>) Json.parse(new String(B64.dec(p[0]), StandardCharsets.UTF_8));
            return new Parts(p[0], h, B64.dec(p[1]), B64.dec(p[2]), B64.dec(p[3]), B64.dec(p[4]));
        } catch (RuntimeException e) {
            throw new GeneralSecurityException("JWE mal formado: " + e.getMessage(), e);
        }
    }

    /**
     * Genera el JWE del gatekeeper: header {"alg":"dir","enc":"A256GCM"}, CEK = llave AES de 32 bytes, IV = el IV dado
     * (el mismo que viaja en x-iv), tag de 128 bits, AAD = protected header en Base64URL.
     */
    public static String encryptDir(byte[] plaintext, byte[] key, byte[] iv, CryptoLog log) throws GeneralSecurityException {
        if (key == null || key.length != 32) throw new GeneralSecurityException("A256GCM requiere una llave AES de 32 bytes (llegó " + (key == null ? 0 : key.length) + ")");
        if (iv == null || iv.length != GCM_IV_BYTES) throw new GeneralSecurityException("El IV debe ser de 12 bytes (llegó " + (iv == null ? 0 : iv.length) + ")");
        String protectedB64 = B64E.encodeToString(("{\"alg\":\"" + DIR_ALG + "\",\"enc\":\"" + DIR_ENC + "\"}").getBytes(StandardCharsets.UTF_8));
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BYTES * 8, iv));
        c.updateAAD(protectedB64.getBytes(StandardCharsets.US_ASCII));
        byte[] out = c.doFinal(plaintext);
        byte[] ct = Arrays.copyOf(out, out.length - GCM_TAG_BYTES);
        byte[] tag = Arrays.copyOfRange(out, out.length - GCM_TAG_BYTES, out.length);
        String compact = protectedB64 + ".." + B64E.encodeToString(iv) + "." + B64E.encodeToString(ct) + "." + B64E.encodeToString(tag);
        if (log != null) {
            log.add("JWE (generado) alg=dir enc=A256GCM · llave AES " + CryptoLog.fingerprint(key));
            logParts(log, protectedB64, "{\"alg\":\"dir\",\"enc\":\"A256GCM\"}", iv, ct, tag);
        }
        return compact;
    }

    public static String encryptDir(String plaintext, byte[] key, byte[] iv, CryptoLog log) throws GeneralSecurityException {
        return encryptDir(plaintext.getBytes(StandardCharsets.UTF_8), key, iv, log);
    }

    /**
     * Descifra un JWE del gatekeeper validando: header alg=dir y enc=A256GCM, clave cifrada vacía, IV de 12 bytes,
     * tag de 128 bits y (si se da) que el IV del JWE coincida con x-iv.
     */
    public static String decryptDir(String compact, byte[] key, byte[] expectedIv, CryptoLog log) throws GeneralSecurityException {
        Parts p = parts(compact);
        if (log != null) logParts(log, p.protectedB64(), Json.write(p.header()), p.iv(), p.ciphertext(), p.tag());
        validateDir(p, log);
        if (expectedIv != null) {
            if (MessageDigest.isEqual(expectedIv, p.iv())) { if (log != null) log.ok("El IV del JWE coincide con x-iv"); }
            else if (log != null) log.warn("El IV del JWE (" + B64E.encodeToString(p.iv()) + ") NO coincide con x-iv (" + B64E.encodeToString(expectedIv)
                    + "): el backend debe usar el mismo IV en ambos");
        }
        if (key == null || key.length != 32) throw new GeneralSecurityException("A256GCM requiere una llave AES de 32 bytes (llegó " + (key == null ? 0 : key.length) + ")");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BYTES * 8, p.iv()));
        c.updateAAD(p.protectedB64().getBytes(StandardCharsets.US_ASCII));
        byte[] in = new byte[p.ciphertext().length + p.tag().length];
        System.arraycopy(p.ciphertext(), 0, in, 0, p.ciphertext().length);
        System.arraycopy(p.tag(), 0, in, p.ciphertext().length, p.tag().length);
        try {
            byte[] pt = c.doFinal(in);
            if (log != null) log.ok("AES-GCM: tag verificado, " + pt.length + " bytes de texto plano");
            return new String(pt, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            if (log != null) log.warn("AES-GCM: el tag no verifica (llave, IV, header o ciphertext no corresponden)");
            throw new GeneralSecurityException("Tag GCM inválido: la llave, el IV, el header o el ciphertext no corresponden", e);
        }
    }

    /** Valida el encabezado y las longitudes del JWE del gatekeeper. */
    public static void validateDir(Parts p, CryptoLog log) throws GeneralSecurityException {
        Object alg = p.header().get("alg"), enc = p.header().get("enc");
        if (!DIR_ALG.equals(alg) || !DIR_ENC.equals(enc)) {
            if (log != null) log.warn("Header inválido: alg=" + alg + " enc=" + enc + " (se espera alg=dir enc=A256GCM)");
            throw new GeneralSecurityException("Header del JWE inválido: alg=" + alg + ", enc=" + enc + " (se espera alg=dir, enc=A256GCM)");
        }
        if (log != null) log.ok("Header válido: alg=dir enc=A256GCM");
        if (p.encryptedKey().length != 0 && log != null) log.warn("Con alg=dir la parte de clave cifrada debe ir vacía (trae " + p.encryptedKey().length + " bytes)");
        if (p.iv().length != GCM_IV_BYTES) {
            if (log != null) log.warn("IV de " + p.iv().length + " bytes (se esperan 12)");
            throw new GeneralSecurityException("IV del JWE de " + p.iv().length + " bytes (se esperan 12)");
        }
        if (p.tag().length != GCM_TAG_BYTES) {
            if (log != null) log.warn("Tag de " + p.tag().length * 8 + " bits (se esperan 128)");
            throw new GeneralSecurityException("Tag del JWE de " + p.tag().length * 8 + " bits (se esperan 128)");
        }
        if (log != null) log.ok("IV de 12 bytes y tag de 128 bits");
    }

    static void logParts(CryptoLog log, String protectedB64, String headerJson, byte[] iv, byte[] ct, byte[] tag) {
        log.add("protected header: " + headerJson + "  (" + protectedB64 + ")");
        log.add("iv: " + B64E.encodeToString(iv) + "  (" + iv.length + " bytes)");
        log.add("ciphertext: " + B64E.encodeToString(ct) + "  (" + ct.length + " bytes)");
        log.add("tag: " + B64E.encodeToString(tag) + "  (" + tag.length * 8 + " bits)");
    }

    public static String b64url(byte[] b) { return B64E.encodeToString(b); }
    public static byte[] b64urlDecode(String s) { return B64.dec(s); }
}
