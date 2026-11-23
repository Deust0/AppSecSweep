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
 * alg: RSA-OAEP-256, RSA-OAEP, RSA1_5, dir
 * enc: A128GCM, A192GCM, A256GCM, A128CBC-HS256, A192CBC-HS384, A256CBC-HS512
 */
public final class Jwe {
    private Jwe() {}

    private static final SecureRandom RNG = new SecureRandom();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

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
            String h = new String(B64D.decode(p[0]), StandardCharsets.UTF_8);
            return h.contains("\"enc\"");
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> header(String compact) {
        String[] p = strip(compact).split("\\.", -1);
        return (Map<String, Object>) Json.parse(new String(B64D.decode(p[0]), StandardCharsets.UTF_8));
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

        String protectedB64 = B64.encodeToString(Json.write(h).getBytes(StandardCharsets.UTF_8));
        byte[] aad = protectedB64.getBytes(StandardCharsets.US_ASCII);
        byte[][] ivCtTag = contentEncrypt(enc, cek, plaintext, aad);
        return protectedB64 + "." + B64.encodeToString(encryptedKey) + "." + B64.encodeToString(ivCtTag[0])
                + "." + B64.encodeToString(ivCtTag[1]) + "." + B64.encodeToString(ivCtTag[2]);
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
            cek = unwrapKey(alg, B64D.decode(p[1]), prm.privateKey);
        }
        byte[] aad = p[0].getBytes(StandardCharsets.US_ASCII);
        byte[] pt = contentDecrypt(enc, cek, B64D.decode(p[2]), B64D.decode(p[3]), B64D.decode(p[4]), aad);
        return new String(pt, StandardCharsets.UTF_8);
    }

    private static String strip(String s) {
        String t = s.trim();
        if (t.startsWith("\"") && t.endsWith("\"")) t = t.substring(1, t.length() - 1);
        return t;
    }

    // ---- Envoltura de la llave de contenido (CEK) ----

    private static Cipher rsaCipher(String alg) throws GeneralSecurityException {
        switch (alg) {
            case "RSA-OAEP-256": return Cipher.getInstance("RSA/ECB/OAEPPadding");
            case "RSA-OAEP": return Cipher.getInstance("RSA/ECB/OAEPPadding");
            case "RSA1_5": return Cipher.getInstance("RSA/ECB/PKCS1Padding");
            default: throw new GeneralSecurityException("alg no soportado: " + alg);
        }
    }

    private static OAEPParameterSpec oaep(String alg) {
        if ("RSA-OAEP-256".equals(alg))
            return new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
        if ("RSA-OAEP".equals(alg))
            return new OAEPParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT);
        return null;
    }

    private static byte[] wrapKey(String alg, byte[] cek, PublicKey pub) throws GeneralSecurityException {
        Cipher c = rsaCipher(alg);
        OAEPParameterSpec spec = oaep(alg);
        if (spec != null) c.init(Cipher.ENCRYPT_MODE, pub, spec); else c.init(Cipher.ENCRYPT_MODE, pub);
        return c.doFinal(cek);
    }

    private static byte[] unwrapKey(String alg, byte[] ek, PrivateKey priv) throws GeneralSecurityException {
        Cipher c = rsaCipher(alg);
        OAEPParameterSpec spec = oaep(alg);
        if (spec != null) c.init(Cipher.DECRYPT_MODE, priv, spec); else c.init(Cipher.DECRYPT_MODE, priv);
        return c.doFinal(ek);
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

    public static String b64url(byte[] b) { return B64.encodeToString(b); }
    public static byte[] b64urlDecode(String s) { return B64D.decode(s); }
}
