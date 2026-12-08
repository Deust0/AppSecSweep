package com.blackcore.appsecsweep.cli;

import com.blackcore.appsecsweep.crypto.B64;
import com.blackcore.appsecsweep.crypto.CryptoLog;
import com.blackcore.appsecsweep.crypto.Hybrid;
import com.blackcore.appsecsweep.crypto.Jwe;
import com.blackcore.appsecsweep.crypto.Pem;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;

/**
 * Generador / verificador del JWE del gatekeeper desde la línea de comandos (sin Burp):
 * <pre>
 *   java -cp appsec-sweep-0.5.0.jar com.blackcore.appsecsweep.cli.JweTool -key KEY -aes-payload payload.json
 *   java -cp appsec-sweep-0.5.0.jar com.blackcore.appsecsweep.cli.JweTool -key KEY -iv IV -aes-payload payload.json
 *   ... -rsa-pub gatekeeper.pem [-key-format base64]   → además genera x-key con RSA-OAEP-256
 *   ... -decrypt JWE -key KEY [-iv IV]                  → descifra y valida (IV del JWE = x-iv)
 *   ... -x-key VALOR -x-iv VALOR -rsa-priv priv.pem -decrypt JWE   → recupera la llave AES de x-key y descifra
 * </pre>
 * KEY e IV en Base64 o Base64URL (la llave también puede ser texto Base64 de 32 bytes). Sin -iv se genera uno de 12 bytes.
 */
public final class JweTool {
    private JweTool() {}

    public static void main(String[] args) throws Exception {
        Map<String, String> a = new HashMap<>();
        for (int i = 0; i < args.length; i++) {
            String k = args[i];
            if (!k.startsWith("-")) usage("Argumento inesperado: " + k);
            a.put(k.substring(1).toLowerCase(), i + 1 < args.length && !args[i + 1].startsWith("-") ? args[++i] : "true");
        }
        if (a.isEmpty() || a.containsKey("h") || a.containsKey("help")) usage(null);
        CryptoLog log = new CryptoLog(null);
        Hybrid.Config cfg = new Hybrid.Config();
        cfg.content = Hybrid.ContentFormat.JWE_DIR;
        cfg.encoding = Hybrid.Encoding.BASE64URL;
        cfg.keyFormat = "base64".equalsIgnoreCase(a.get("key-format")) ? Hybrid.KeyFormat.BASE64 : Hybrid.KeyFormat.BINARY;
        cfg.normalize();

        byte[] key = null;
        if (a.containsKey("x-key")) {
            if (!a.containsKey("rsa-priv")) usage("-x-key requiere -rsa-priv");
            PrivateKey priv = Pem.privateKey(a.get("rsa-priv"));
            String xiv = a.getOrDefault("x-iv", a.get("iv"));
            if (xiv == null) usage("-x-key requiere -x-iv");
            Hybrid.Session s = Hybrid.recover(a.get("x-key"), xiv, cfg, priv, log);
            key = s.key();
            a.put("iv", B64.url(s.iv()));
        } else if (a.containsKey("key")) {
            key = Hybrid.aesKeyFrom(B64.dec(a.get("key")).length == 32 ? B64.dec(a.get("key")) : a.get("key").getBytes(StandardCharsets.US_ASCII), 32, log);
        } else usage("Falta -key (o -x-key con -rsa-priv)");

        byte[] iv = null;
        if (a.containsKey("iv")) {
            iv = B64.dec(a.get("iv"));
            if (iv.length != 12) usage("El IV debe ser de 12 bytes (llegó " + iv.length + ")");
        }

        if (a.containsKey("decrypt")) {
            String jwe = a.get("decrypt");
            if (Files.isRegularFile(Path.of(jwe))) jwe = Files.readString(Path.of(jwe)).trim();
            String pt = Jwe.decryptDir(jwe, key, iv, log);
            print(log);
            System.out.println("plaintext: " + pt);
            return;
        }

        String file = a.get("aes-payload");
        if (file == null) usage("Falta -aes-payload payload.json (o -decrypt JWE)");
        byte[] payload = Files.readAllBytes(Path.of(file));
        if (iv == null) {
            iv = new byte[12];
            new SecureRandom().nextBytes(iv);
            log.add("IV generado (no se pasó -iv)");
        }
        String jwe = Jwe.encryptDir(payload, key, iv, log);
        String xKey = null;
        if (a.containsKey("rsa-pub")) {
            PublicKey pub = Pem.publicKey(a.get("rsa-pub"));
            xKey = Hybrid.wrapKey(cfg, new Hybrid.Session(key, iv), pub, log);
        }
        // Comprobación: el JWE generado se descifra con la misma llave y el mismo IV
        Jwe.decryptDir(jwe, key, iv, log);
        print(log);
        System.out.println();
        System.out.println("x-iv: " + B64.url(iv));
        if (xKey != null) System.out.println("x-key: " + xKey);
        System.out.println("jwe: " + jwe);
    }

    private static void print(CryptoLog log) {
        for (String l : log.lines()) System.out.println(l);
    }

    private static void usage(String err) {
        if (err != null) System.err.println("Error: " + err + "\n");
        System.err.println("""
                Uso:
                  JweTool -key KEY [-iv IV] -aes-payload payload.json [-rsa-pub gatekeeper.pem] [-key-format binary|base64]
                  JweTool -key KEY [-iv IV] -decrypt JWE|archivo
                  JweTool -x-key X_KEY -x-iv X_IV -rsa-priv privada.pem -decrypt JWE|archivo
                KEY: llave AES-256 en Base64/Base64URL (32 bytes). IV: 12 bytes en Base64/Base64URL (el mismo que va en x-iv).
                Header del JWE: {"alg":"dir","enc":"A256GCM"} - tag de 128 bits - x-key con RSA-OAEP-256 (MGF1 SHA-256).""");
        System.exit(err == null ? 0 : 2);
    }
}
