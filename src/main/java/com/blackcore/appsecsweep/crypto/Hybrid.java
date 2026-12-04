package com.blackcore.appsecsweep.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Cifrado híbrido por request (esquema típico de gatekeepers bancarios):
 * 1. Se genera una llave AES y un IV aleatorios por request.
 * 2. El cuerpo/parámetro se cifra con AES (GCM, CBC o CTR).
 * 3. La llave AES se cifra con la llave pública RSA del gatekeeper → x-key.
 * 4. El IV viaja en x-iv (en claro o también cifrado con RSA).
 * 5. La respuesta se descifra con la misma llave/IV o con x-key/x-iv de la respuesta (llave privada del cliente).
 */
public final class Hybrid {
    private Hybrid() {}

    private static final SecureRandom RNG = new SecureRandom();

    public enum Encoding { BASE64, BASE64URL, HEX }
    public enum Carrier { HEADER, QUERY }
    public enum Placement { BODY_RAW, BODY_JSON_FIELD, QUERY_PARAM, FORM_PARAM }
    public enum ResponseMode { SAME_KEY, RESPONSE_HEADERS, NONE }

    /** Configuración completa del esquema (editable desde la pestaña Cifrado o el perfil JSON). */
    public static final class Config {
        public String keyWrap = "RSA-OAEP-256";            // RSA-OAEP-256 | RSA-OAEP | RSA1_5
        public String cipher = "AES/GCM/NoPadding";         // AES/GCM/NoPadding | AES/CBC/PKCS5Padding | AES/CTR/NoPadding
        public int keyBits = 256;                           // 128 | 192 | 256
        public int ivBytes = 12;                            // 12 (GCM) | 16 (CBC/CTR)
        public int gcmTagBits = 128;
        public Encoding encoding = Encoding.BASE64;
        public boolean encryptIv = false;                   // el IV también se cifra con RSA
        public String keyName = "x-key";
        public String ivName = "x-iv";
        public Carrier carrier = Carrier.HEADER;            // x-key/x-iv como cabeceras o parámetros de query
        public Placement placement = Placement.BODY_RAW;    // dónde va el texto cifrado
        public String field = "data";                       // campo JSON (admite a.b) o nombre del parámetro
        public ResponseMode responseMode = ResponseMode.SAME_KEY;
        public String responseField = "";                   // vacío = detectar automáticamente
        public PublicKey serverPublicKey;                   // cifra la llave AES de cada request
        public PrivateKey clientPrivateKey;                 // descifra x-key de la respuesta (modo RESPONSE_HEADERS)
        public PrivateKey capturePrivateKey;                // opcional: descifra requests capturados (llave privada del gatekeeper en QA)

        public Config copy() {
            Config c = new Config();
            c.keyWrap = keyWrap; c.cipher = cipher; c.keyBits = keyBits; c.ivBytes = ivBytes; c.gcmTagBits = gcmTagBits;
            c.encoding = encoding; c.encryptIv = encryptIv; c.keyName = keyName; c.ivName = ivName; c.carrier = carrier;
            c.placement = placement; c.field = field; c.responseMode = responseMode; c.responseField = responseField;
            c.serverPublicKey = serverPublicKey; c.clientPrivateKey = clientPrivateKey; c.capturePrivateKey = capturePrivateKey;
            return c;
        }

        public String summary() {
            return cipher.replace("/NoPadding", "").replace("/PKCS5Padding", "") + "-" + keyBits + " + " + keyWrap
                    + " · " + keyName + "/" + ivName + " en " + (carrier == Carrier.HEADER ? "cabeceras" : "query")
                    + " · cifrado en " + switch (placement) {
                        case BODY_RAW -> "body";
                        case BODY_JSON_FIELD -> "JSON." + field;
                        case QUERY_PARAM -> "query ?" + field + "=";
                        case FORM_PARAM -> "form " + field + "=";
                    };
        }
    }

    /** Llave e IV usados en un request (para descifrar su respuesta). */
    public record Session(byte[] key, byte[] iv) {}

    /** Resultado de cifrar: valores listos para poner en el cable. */
    public record Sealed(String encKey, String encIv, String ciphertext, Session session) {}

    public static Session newSession(Config c) {
        byte[] k = new byte[c.keyBits / 8];
        byte[] iv = new byte[c.ivBytes];
        RNG.nextBytes(k);
        RNG.nextBytes(iv);
        return new Session(k, iv);
    }

    public static Sealed seal(String plaintext, Config c) throws GeneralSecurityException {
        return seal(plaintext.getBytes(StandardCharsets.UTF_8), c, newSession(c), c.serverPublicKey);
    }

    /** Cifra con una sesión y llave pública dadas (las pruebas usan llaves/IV alterados). */
    public static Sealed seal(byte[] plaintext, Config c, Session s, PublicKey pub) throws GeneralSecurityException {
        if (pub == null) throw new GeneralSecurityException("Falta la llave pública del gatekeeper");
        byte[] ct = aes(Cipher.ENCRYPT_MODE, c, s.key(), s.iv(), plaintext);
        String encKey = encode(rsa(Cipher.ENCRYPT_MODE, c.keyWrap, pub, s.key()), c.encoding);
        String encIv = c.encryptIv ? encode(rsa(Cipher.ENCRYPT_MODE, c.keyWrap, pub, s.iv()), c.encoding) : encode(s.iv(), c.encoding);
        return new Sealed(encKey, encIv, encode(ct, c.encoding), s);
    }

    /** Descifra un texto cifrado con la llave/IV de la sesión. */
    public static String open(String ciphertext, Config c, Session s) throws GeneralSecurityException {
        return new String(aes(Cipher.DECRYPT_MODE, c, s.key(), s.iv(), decode(ciphertext.trim(), c.encoding)), StandardCharsets.UTF_8);
    }

    /** Recupera la sesión a partir de x-key/x-iv usando una llave privada. */
    public static Session recover(String encKey, String encIv, Config c, PrivateKey priv) throws GeneralSecurityException {
        if (priv == null) throw new GeneralSecurityException("Falta la llave privada para descifrar " + c.keyName);
        byte[] k = rsa(Cipher.DECRYPT_MODE, c.keyWrap, priv, decode(encKey.trim(), c.encoding));
        byte[] iv = c.encryptIv ? rsa(Cipher.DECRYPT_MODE, c.keyWrap, priv, decode(encIv.trim(), c.encoding)) : decode(encIv.trim(), c.encoding);
        return new Session(k, iv);
    }

    // ---------- Primitivas ----------

    static byte[] aes(int mode, Config c, byte[] key, byte[] iv, byte[] in) throws GeneralSecurityException {
        Cipher ci = Cipher.getInstance(c.cipher);
        SecretKeySpec k = new SecretKeySpec(key, "AES");
        if (c.cipher.contains("/GCM/")) ci.init(mode, k, new GCMParameterSpec(c.gcmTagBits, iv));
        else if (c.cipher.contains("/ECB/")) ci.init(mode, k);
        else ci.init(mode, k, new IvParameterSpec(iv));
        return ci.doFinal(in);
    }

    static byte[] rsa(int mode, String alg, Key key, byte[] in) throws GeneralSecurityException {
        Cipher c;
        switch (alg) {
            case "RSA-OAEP-256" -> {
                c = Cipher.getInstance("RSA/ECB/OAEPPadding");
                c.init(mode, key, new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
            }
            case "RSA-OAEP-256-MGF1SHA1" -> {
                c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // MGF1 con SHA-1 (por defecto del proveedor Java)
                c.init(mode, key);
            }
            case "RSA-OAEP" -> {
                c = Cipher.getInstance("RSA/ECB/OAEPPadding");
                c.init(mode, key, new OAEPParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT));
            }
            case "RSA1_5" -> {
                c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
                c.init(mode, key);
            }
            default -> throw new GeneralSecurityException("Envoltura de llave no soportada: " + alg);
        }
        return c.doFinal(in);
    }

    public static String encode(byte[] b, Encoding e) {
        return switch (e) {
            case BASE64 -> Base64.getEncoder().encodeToString(b);
            case BASE64URL -> Base64.getUrlEncoder().withoutPadding().encodeToString(b);
            case HEX -> HexFormat.of().formatHex(b);
        };
    }

    public static byte[] decode(String s, Encoding e) {
        return switch (e) {
            case BASE64 -> Base64.getMimeDecoder().decode(s);
            case BASE64URL -> Base64.getUrlDecoder().decode(s.replace("=", ""));
            case HEX -> HexFormat.of().parseHex(s.toLowerCase(Locale.ROOT));
        };
    }

    /** ¿Parece un valor cifrado en esta codificación? (para detectar el campo de la respuesta). */
    public static boolean looksEncoded(String s, Encoding e) {
        if (s == null) return false;
        String t = s.trim();
        if (t.length() < 16) return false;
        return switch (e) {
            case BASE64 -> t.matches("[A-Za-z0-9+/\\r\\n]+={0,2}");
            case BASE64URL -> t.matches("[A-Za-z0-9_-]+={0,2}");
            case HEX -> t.matches("[0-9a-fA-F]+") && t.length() % 2 == 0;
        };
    }

    /** Prueba de ida y vuelta con la configuración (botón "Probar cifrado"). */
    public static String selfTest(Config c) {
        StringBuilder out = new StringBuilder();
        try {
            Sealed s = seal("{\"prueba\":\"AppSec Sweep\",\"ñ\":1}", c);
            out.append("✔ Cifrado OK: ").append(c.keyName).append(" = ").append(abbrev(s.encKey())).append(", ")
                    .append(c.ivName).append(" = ").append(abbrev(s.encIv())).append(", cifrado = ").append(abbrev(s.ciphertext())).append('\n');
            String back = open(s.ciphertext(), c, s.session());
            out.append("✔ Descifrado con la misma llave/IV: ").append(back).append('\n');
            PrivateKey pk = c.capturePrivateKey != null ? c.capturePrivateKey : c.clientPrivateKey;
            if (pk != null) {
                try {
                    Session r = recover(s.encKey(), s.encIv(), c, pk);
                    out.append(MessageDigest.isEqual(r.key(), s.session().key())
                            ? "✔ La llave privada cargada corresponde a la pública: puede descifrar requests capturados\n"
                            : "⚠ La llave privada no recupera la misma llave AES\n");
                } catch (GeneralSecurityException e) {
                    out.append("ℹ La llave privada cargada no corresponde a la pública del gatekeeper (normal si es la del cliente)\n");
                }
            }
        } catch (Exception e) {
            out.append("✖ Error: ").append(e.getClass().getSimpleName()).append(": ").append(e.getMessage());
        }
        return out.toString();
    }

    private static String abbrev(String s) { return s.length() > 28 ? s.substring(0, 28) + "…(" + s.length() + ")" : s; }
}
