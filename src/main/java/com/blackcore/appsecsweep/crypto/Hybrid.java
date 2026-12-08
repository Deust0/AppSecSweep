package com.blackcore.appsecsweep.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * Cifrado híbrido por request (esquema típico de gatekeepers bancarios):
 * 1. Se genera una llave AES-256 y un IV de 12 bytes aleatorios por request.
 * 2. El cuerpo/parámetro se cifra con AES: como JWE {"alg":"dir","enc":"A256GCM"} con ese MISMO IV (contenido JWE_DIR)
 *    o como AES crudo (GCM, CBC o CTR) codificado en Base64 (contenido AES_RAW).
 * 3. La llave AES (32 bytes binarios o su texto Base64) se cifra con RSA-OAEP-256 y la llave pública del gatekeeper → x-key.
 * 4. El IV viaja en x-iv (opcionalmente cifrado con RSA).
 * 5. La respuesta se descifra con la misma llave/IV (SAME_KEY) o con x-key/x-iv de la respuesta (llave privada del cliente).
 * Solo se usa RSA-OAEP-256 (RSA/ECB/OAEPWithSHA-256AndMGF1Padding con MGF1 SHA-256): nunca OAEP SHA-1 ni PKCS#1 v1.5.
 * x-key, x-iv y el JWE se decodifican aceptando Base64URL y Base64 estándar.
 */
public final class Hybrid {
    private Hybrid() {}

    private static final SecureRandom RNG = new SecureRandom();

    public enum Encoding { BASE64, BASE64URL, HEX }
    public enum Carrier { HEADER, QUERY }
    /** PARAMS_JWE = "Encrypt Query Param as JWE": cada parámetro elegido se cifra como JWE por separado. */
    public enum Placement { BODY_RAW, BODY_JSON_FIELD, QUERY_PARAM, FORM_PARAM, PARAMS_JWE }
    public enum ResponseMode { SAME_KEY, RESPONSE_HEADERS, NONE }
    /** Formato del contenido cifrado. */
    public enum ContentFormat { AES_RAW, JWE_DIR }
    /** Qué se cifra con RSA: la llave AES en bytes (32) o su texto Base64. Al descifrar se detectan ambos. */
    public enum KeyFormat { BINARY, BASE64 }
    /** Modo parámetros JWE: dónde están los parámetros a cifrar. */
    public enum ParamScope { QUERY, BODY, BOTH }
    /**
     * Llave AES e IV de cada request: RANDOM = nuevos por request (x-key/x-iv variables);
     * CAPTURED = los del request capturado (línea base): se reenvían los mismos x-key/x-iv y se cifra con su llave/IV.
     */
    public enum SessionMode { RANDOM, CAPTURED }

    /** Configuración completa del esquema (editable desde la pestaña Cifrado o el perfil JSON). */
    public static final class Config {
        public String keyWrap = Jwe.RSA_OAEP_256;           // único soportado
        public String cipher = "AES/GCM/NoPadding";         // AES/GCM/NoPadding | AES/CBC/PKCS5Padding | AES/CTR/NoPadding
        public int keyBits = 256;                           // 128 | 192 | 256
        public int ivBytes = 12;                            // 12 (GCM) | 16 (CBC/CTR)
        public int gcmTagBits = 128;
        public Encoding encoding = Encoding.BASE64;         // al codificar; al decodificar se acepta Base64 y Base64URL
        public ContentFormat content = ContentFormat.AES_RAW;
        public KeyFormat keyFormat = KeyFormat.BINARY;
        public boolean encryptIv = false;                   // el IV también se cifra con RSA
        public String keyName = "x-key";
        public String ivName = "x-iv";
        public Carrier carrier = Carrier.HEADER;            // x-key/x-iv como cabeceras o parámetros de query
        public Placement placement = Placement.BODY_RAW;    // dónde va el texto cifrado
        public String field = "data";                       // campo JSON (admite a.b) o nombre del parámetro
        public ParamScope paramScope = ParamScope.QUERY;    // PARAMS_JWE: query, body o ambos
        public List<String> paramFields = new ArrayList<>(); // PARAMS_JWE: vacío = detectar (valores que parecen JWE)
        public SessionMode sessionMode = SessionMode.RANDOM;
        public ResponseMode responseMode = ResponseMode.SAME_KEY;
        public String responseField = "";                   // vacío = detectar automáticamente
        public PublicKey serverPublicKey;                   // cifra la llave AES de cada request
        public PrivateKey clientPrivateKey;                 // descifra x-key de la respuesta (modo RESPONSE_HEADERS)
        public PrivateKey capturePrivateKey;                // opcional: descifra requests capturados (llave privada del gatekeeper en QA)

        public Config copy() {
            Config c = new Config();
            c.keyWrap = keyWrap; c.cipher = cipher; c.keyBits = keyBits; c.ivBytes = ivBytes; c.gcmTagBits = gcmTagBits;
            c.encoding = encoding; c.content = content; c.keyFormat = keyFormat; c.encryptIv = encryptIv;
            c.keyName = keyName; c.ivName = ivName; c.carrier = carrier; c.placement = placement; c.field = field;
            c.paramScope = paramScope; c.paramFields = new ArrayList<>(paramFields);
            c.responseMode = responseMode; c.responseField = responseField; c.sessionMode = sessionMode;
            c.serverPublicKey = serverPublicKey; c.clientPrivateKey = clientPrivateKey; c.capturePrivateKey = capturePrivateKey;
            return c;
        }

        /** Solo RSA-OAEP-256; el contenido JWE_DIR (y el modo parámetros JWE) impone AES-256-GCM, IV de 12 bytes y tag de 128 bits. */
        public Config normalize() {
            keyWrap = Jwe.RSA_OAEP_256;
            if (placement == Placement.PARAMS_JWE) content = ContentFormat.JWE_DIR;
            if (content == ContentFormat.JWE_DIR) { cipher = "AES/GCM/NoPadding"; keyBits = 256; ivBytes = 12; gcmTagBits = 128; }
            return this;
        }

        public boolean gcm() { return cipher.contains("/GCM/"); }

        public String contentLabel() {
            return content == ContentFormat.JWE_DIR ? "JWE dir/A256GCM (IV = " + ivName + ")"
                    : cipher.replace("/NoPadding", "").replace("/PKCS5Padding", "") + "-" + keyBits;
        }

        public String summary() {
            return contentLabel() + " + " + keyWrap + (keyFormat == KeyFormat.BASE64 ? " (llave en Base64)" : "")
                    + (sessionMode == SessionMode.CAPTURED ? " · " + keyName + "/" + ivName + " del request capturado" : "")
                    + " · " + keyName + "/" + ivName + " en " + (carrier == Carrier.HEADER ? "cabeceras" : "query")
                    + " · cifrado en " + switch (placement) {
                        case BODY_RAW -> "body";
                        case BODY_JSON_FIELD -> "JSON." + field;
                        case QUERY_PARAM -> "query ?" + field + "=";
                        case FORM_PARAM -> "form " + field + "=";
                        case PARAMS_JWE -> "parámetros como JWE (" + (paramScope == ParamScope.BOTH ? "query + body" : paramScope == ParamScope.QUERY ? "query" : "body")
                                + (paramFields.isEmpty() ? ", detectados" : ": " + String.join(", ", paramFields)) + ")";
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
        return seal(plaintext.getBytes(StandardCharsets.UTF_8), c, newSession(c), c.serverPublicKey, null);
    }

    public static Sealed seal(byte[] plaintext, Config c, Session s, PublicKey pub) throws GeneralSecurityException {
        return seal(plaintext, c, s, pub, null);
    }

    /** Cifra con una sesión y llave pública dadas (las pruebas usan llaves/IV alterados). */
    public static Sealed seal(byte[] plaintext, Config c, Session s, PublicKey pub, CryptoLog log) throws GeneralSecurityException {
        if (pub == null) throw new GeneralSecurityException("Falta la llave pública del gatekeeper");
        String encKey = wrapKey(c, s, pub, log);
        String encIv = encodeIv(c, s, pub, log);
        return new Sealed(encKey, encIv, encryptContent(plaintext, c, s, log), s);
    }

    /** x-key = RSA-OAEP-256(llave AES en bytes o en Base64). */
    public static String wrapKey(Config c, Session s, PublicKey pub, CryptoLog log) throws GeneralSecurityException {
        byte[] material = c.keyFormat == KeyFormat.BASE64 ? B64.std(s.key()).getBytes(StandardCharsets.US_ASCII) : s.key();
        String encKey = encode(Jwe.rsaOaep256(Cipher.ENCRYPT_MODE, pub, material), c.encoding);
        if (log != null) {
            log.add("llave AES: " + CryptoLog.fingerprint(s.key()) + " · se cifra como "
                    + (c.keyFormat == KeyFormat.BASE64 ? "texto Base64 (" + material.length + " caracteres)" : s.key().length + " bytes binarios"));
            log.add(c.keyName + ": RSA-OAEP-256 (" + Jwe.RSA_TRANSFORMATION + ", MGF1 SHA-256) → " + abbrev(encKey));
        }
        return encKey;
    }

    /** x-iv: el MISMO IV que usa el contenido (en el JWE es el campo iv). */
    public static String encodeIv(Config c, Session s, PublicKey pub, CryptoLog log) throws GeneralSecurityException {
        if (c.gcm() && s.iv().length != 12 && log != null) log.warn("IV de " + s.iv().length + " bytes; AES-GCM del gatekeeper espera 12");
        String encIv = c.encryptIv ? encode(Jwe.rsaOaep256(Cipher.ENCRYPT_MODE, pub, s.iv()), c.encoding) : encode(s.iv(), c.encoding);
        if (log != null) log.add(c.ivName + ": " + encIv + (c.encryptIv ? " (IV cifrado con RSA-OAEP-256)" : " (" + s.iv().length + " bytes)"));
        return encIv;
    }

    /** Cifra el contenido con la llave/IV de la sesión (JWE dir con el mismo IV, o AES crudo). */
    public static String encryptContent(byte[] plaintext, Config c, Session s, CryptoLog log) throws GeneralSecurityException {
        if (c.content == ContentFormat.JWE_DIR) return Jwe.encryptDir(plaintext, s.key(), s.iv(), log);
        byte[] out = aes(Cipher.ENCRYPT_MODE, c, s.key(), s.iv(), plaintext);
        if (log != null) logAes(log, c, s, out);
        return encode(out, c.encoding);
    }

    /** Descifra un texto cifrado con la llave/IV de la sesión. */
    public static String open(String ciphertext, Config c, Session s) throws GeneralSecurityException {
        return open(ciphertext, c, s, null);
    }

    public static String open(String ciphertext, Config c, Session s, CryptoLog log) throws GeneralSecurityException {
        if (c.content == ContentFormat.JWE_DIR) return Jwe.decryptDir(ciphertext.trim(), s.key(), s.iv(), log);
        byte[] in;
        try {
            in = decode(ciphertext.trim(), c.encoding);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("El texto cifrado no es " + c.encoding + " válido", e);
        }
        if (log != null) logAes(log, c, s, in);
        if (c.gcm() && s.iv().length != 12) {
            if (log != null) log.warn("IV de " + s.iv().length + " bytes (se esperan 12)");
            throw new GeneralSecurityException("IV de " + s.iv().length + " bytes (AES-GCM requiere 12)");
        }
        byte[] pt = aes(Cipher.DECRYPT_MODE, c, s.key(), s.iv(), in);
        if (log != null) log.ok("Descifrado AES: " + pt.length + " bytes");
        return new String(pt, StandardCharsets.UTF_8);
    }

    private static void logAes(CryptoLog log, Config c, Session s, byte[] data) {
        log.add("AES " + c.cipher + " · llave " + CryptoLog.fingerprint(s.key()));
        log.add("iv: " + B64.url(s.iv()) + "  (" + s.iv().length + " bytes)");
        int t = c.gcmTagBits / 8;
        if (c.gcm() && data.length >= t) {
            log.add("ciphertext: " + B64.url(Arrays.copyOf(data, data.length - t)) + "  (" + (data.length - t) + " bytes)");
            log.add("tag: " + B64.url(Arrays.copyOfRange(data, data.length - t, data.length)) + "  (" + c.gcmTagBits + " bits)");
        } else log.add("ciphertext: " + B64.url(data) + "  (" + data.length + " bytes)");
    }

    /** Recupera la sesión a partir de x-key/x-iv usando una llave privada (solo RSA-OAEP-256). */
    public static Session recover(String encKey, String encIv, Config c, PrivateKey priv) throws GeneralSecurityException {
        return recover(encKey, encIv, c, priv, null);
    }

    public static Session recover(String encKey, String encIv, Config c, PrivateKey priv, CryptoLog log) throws GeneralSecurityException {
        if (priv == null) throw new GeneralSecurityException("Falta la llave privada para descifrar " + c.keyName);
        byte[] wrapped;
        try {
            wrapped = decode(encKey.trim(), c.encoding);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException(c.keyName + " no es Base64/Base64URL válido", e);
        }
        if (log != null) log.add(c.keyName + ": " + abbrev(encKey.trim()) + " (" + wrapped.length + " bytes) → RSA-OAEP-256 (" + Jwe.RSA_TRANSFORMATION + ")");
        byte[] raw;
        try {
            raw = Jwe.rsaOaep256(Cipher.DECRYPT_MODE, priv, wrapped);
        } catch (GeneralSecurityException e) {
            if (log != null) log.warn("RSA-OAEP-256 no pudo descifrar " + c.keyName + " (otra llave privada, o el cliente no usó OAEP SHA-256 / MGF1 SHA-256)");
            throw e;
        }
        byte[] k = aesKeyFrom(raw, c.keyBits / 8, log);
        byte[] iv;
        try {
            iv = c.encryptIv ? Jwe.rsaOaep256(Cipher.DECRYPT_MODE, priv, decode(encIv.trim(), c.encoding)) : decode(encIv.trim(), c.encoding);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException(c.ivName + " no es Base64/Base64URL válido", e);
        }
        if (log != null) {
            log.add(c.ivName + ": " + B64.url(iv) + " (" + iv.length + " bytes)");
            if (c.gcm() && iv.length != 12) log.warn(c.ivName + " de " + iv.length + " bytes; AES-GCM espera 12");
        }
        return new Session(k, iv);
    }

    /** Llave AES obtenida tras RSA: N bytes binarios, o el texto Base64/Base64URL de esos N bytes. */
    public static byte[] aesKeyFrom(byte[] raw, int expected, CryptoLog log) throws GeneralSecurityException {
        if (raw.length == expected) {
            if (log != null) log.ok("Llave AES binaria (" + expected + " bytes): " + CryptoLog.fingerprint(raw));
            return raw;
        }
        String txt = new String(raw, StandardCharsets.US_ASCII).trim();
        if (txt.matches("[A-Za-z0-9+/_\\-]+={0,2}")) {
            try {
                byte[] k = B64.dec(txt);
                if (k.length == expected) {
                    if (log != null) log.ok("Llave AES en texto Base64 (" + txt.length() + " caracteres) → " + CryptoLog.fingerprint(k));
                    return k;
                }
            } catch (IllegalArgumentException ignored) { }
        }
        if (log != null) log.warn("La llave tras RSA mide " + raw.length + " bytes: no es AES de " + expected + " bytes binarios ni su texto Base64");
        throw new GeneralSecurityException("La llave AES tras RSA mide " + raw.length + " bytes (se esperan " + expected + " binarios o su texto Base64)");
    }

    // ---------- Primitivas ----------

    static byte[] aes(int mode, Config c, byte[] key, byte[] iv, byte[] in) throws GeneralSecurityException {
        Cipher ci = Cipher.getInstance(c.cipher);
        SecretKeySpec k = new SecretKeySpec(key, "AES");
        if (c.gcm()) {
            if (c.gcmTagBits != 128) throw new GeneralSecurityException("Tag GCM de " + c.gcmTagBits + " bits (se esperan 128)");
            ci.init(mode, k, new GCMParameterSpec(c.gcmTagBits, iv));
        } else if (c.cipher.contains("/ECB/")) ci.init(mode, k);
        else ci.init(mode, k, new IvParameterSpec(iv));
        return ci.doFinal(in);
    }

    public static String encode(byte[] b, Encoding e) {
        return switch (e) {
            case BASE64 -> Base64.getEncoder().encodeToString(b);
            case BASE64URL -> B64.url(b);
            case HEX -> HexFormat.of().formatHex(b);
        };
    }

    public static byte[] decode(String s, Encoding e) {
        return switch (e) {
            case BASE64, BASE64URL -> B64.dec(s); // acepta ambos alfabetos, con o sin relleno
            case HEX -> HexFormat.of().parseHex(s.toLowerCase(Locale.ROOT));
        };
    }

    /** ¿Parece un valor cifrado en esta codificación? (para detectar el campo de la respuesta). */
    public static boolean looksEncoded(String s, Encoding e) {
        if (s == null) return false;
        String t = s.trim();
        if (t.length() < 16) return false;
        return switch (e) {
            case BASE64, BASE64URL -> t.matches("[A-Za-z0-9+/_\\-\\r\\n]+={0,2}");
            case HEX -> t.matches("[0-9a-fA-F]+") && t.length() % 2 == 0;
        };
    }

    /** ¿Parece texto cifrado según el formato de contenido? */
    public static boolean looksCipher(String s, Config c) {
        return c.content == ContentFormat.JWE_DIR ? Jwe.looksLikeJwe(s) : looksEncoded(s, c.encoding);
    }

    /** Prueba de ida y vuelta con la configuración (botón "Probar cifrado"), con el log completo del proceso. */
    public static String selfTest(Config c) {
        StringBuilder out = new StringBuilder();
        CryptoLog log = new CryptoLog("Prueba de cifrado");
        try {
            Sealed s = seal("{\"prueba\":\"AppSec Sweep\",\"ñ\":1}".getBytes(StandardCharsets.UTF_8), c, newSession(c), c.serverPublicKey, log);
            out.append("✔ Cifrado OK: ").append(c.keyName).append(" = ").append(abbrev(s.encKey())).append(", ")
                    .append(c.ivName).append(" = ").append(abbrev(s.encIv())).append(", cifrado = ").append(abbrev(s.ciphertext())).append('\n');
            String back = open(s.ciphertext(), c, s.session(), log);
            out.append("✔ Descifrado con la misma llave/IV: ").append(back).append('\n');
            PrivateKey pk = c.capturePrivateKey != null ? c.capturePrivateKey : c.clientPrivateKey;
            if (pk != null) {
                try {
                    Session r = recover(s.encKey(), s.encIv(), c, pk, log);
                    out.append(MessageDigest.isEqual(r.key(), s.session().key())
                            ? "✔ La llave privada cargada corresponde a la pública: puede descifrar requests capturados\n"
                            : "⚠ La llave privada no recupera la misma llave AES\n");
                } catch (GeneralSecurityException e) {
                    out.append("ℹ La llave privada cargada no corresponde a la pública del gatekeeper (normal si es la del cliente)\n");
                }
            }
        } catch (Exception e) {
            out.append("✖ Error: ").append(e.getClass().getSimpleName()).append(": ").append(e.getMessage()).append('\n');
        }
        log.flush();
        return out.append('\n').append(log.text()).toString();
    }

    static String abbrev(String s) { return s.length() > 28 ? s.substring(0, 28) + "…(" + s.length() + ")" : s; }
}
