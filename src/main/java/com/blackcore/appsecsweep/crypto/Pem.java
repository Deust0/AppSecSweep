package com.blackcore.appsecsweep.crypto;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Carga llaves RSA desde PEM (ruta de archivo o texto PEM directo).
 * Privadas: PKCS#8 (BEGIN PRIVATE KEY) y PKCS#1 (BEGIN RSA PRIVATE KEY).
 * Públicas: X.509 (BEGIN PUBLIC KEY), PKCS#1 (BEGIN RSA PUBLIC KEY) y certificados (BEGIN CERTIFICATE).
 */
public final class Pem {
    private Pem() {}

    private static String read(String pathOrPem) throws Exception {
        if (pathOrPem == null || pathOrPem.isBlank()) throw new IllegalArgumentException("Llave no configurada");
        String s = pathOrPem.trim();
        if (s.startsWith("-----BEGIN")) return s;
        return Files.readString(Path.of(s), StandardCharsets.UTF_8);
    }

    private static byte[] der(String pem, String type) {
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        int a = pem.indexOf(begin);
        int b = pem.indexOf(end);
        if (a < 0 || b < 0) return null;
        String body = pem.substring(a + begin.length(), b).replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }

    public static PrivateKey privateKey(String pathOrPem) throws Exception {
        String pem = read(pathOrPem);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        byte[] pk8 = der(pem, "PRIVATE KEY");
        if (pk8 != null) return kf.generatePrivate(new PKCS8EncodedKeySpec(pk8));
        byte[] pk1 = der(pem, "RSA PRIVATE KEY");
        if (pk1 != null) return kf.generatePrivate(new PKCS8EncodedKeySpec(wrapPkcs1Private(pk1)));
        if (pem.contains("ENCRYPTED")) throw new IllegalArgumentException("La llave privada está cifrada con contraseña; expórtala sin contraseña para el ambiente de pruebas");
        throw new IllegalArgumentException("Formato de llave privada no reconocido (se espera PEM RSA)");
    }

    public static PublicKey publicKey(String pathOrPem) throws Exception {
        String pem = read(pathOrPem);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        byte[] x509 = der(pem, "PUBLIC KEY");
        if (x509 != null) return kf.generatePublic(new X509EncodedKeySpec(x509));
        byte[] pk1 = der(pem, "RSA PUBLIC KEY");
        if (pk1 != null) return kf.generatePublic(new X509EncodedKeySpec(wrapPkcs1Public(pk1)));
        byte[] cert = der(pem, "CERTIFICATE");
        if (cert != null) {
            return CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(cert)).getPublicKey();
        }
        throw new IllegalArgumentException("Formato de llave pública no reconocido (se espera PEM RSA o certificado)");
    }

    // ---- ASN.1 mínimo para envolver PKCS#1 en PKCS#8 / X.509 ----

    private static final byte[] RSA_ALG_ID = {
            0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};

    private static byte[] wrapPkcs1Private(byte[] pkcs1) {
        ByteArrayOutputStream inner = new ByteArrayOutputStream();
        inner.writeBytes(new byte[]{0x02, 0x01, 0x00}); // version
        inner.writeBytes(RSA_ALG_ID);
        inner.writeBytes(tlv(0x04, pkcs1));
        return tlv(0x30, inner.toByteArray());
    }

    private static byte[] wrapPkcs1Public(byte[] pkcs1) {
        byte[] bitString = new byte[pkcs1.length + 1];
        System.arraycopy(pkcs1, 0, bitString, 1, pkcs1.length);
        ByteArrayOutputStream inner = new ByteArrayOutputStream();
        inner.writeBytes(RSA_ALG_ID);
        inner.writeBytes(tlv(0x03, bitString));
        return tlv(0x30, inner.toByteArray());
    }

    private static byte[] tlv(int tag, byte[] value) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        int len = value.length;
        if (len < 0x80) o.write(len);
        else if (len < 0x100) { o.write(0x81); o.write(len); }
        else if (len < 0x10000) { o.write(0x82); o.write(len >> 8); o.write(len & 0xff); }
        else { o.write(0x83); o.write(len >> 16); o.write((len >> 8) & 0xff); o.write(len & 0xff); }
        o.writeBytes(value);
        return o.toByteArray();
    }
}
