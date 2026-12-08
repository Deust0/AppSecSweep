package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;
import com.blackcore.appsecsweep.core.Transport;
import com.blackcore.appsecsweep.crypto.Hybrid;
import com.blackcore.appsecsweep.crypto.Jwe;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.List;

/**
 * Pruebas del gatekeeper con cifrado híbrido (x-key / x-iv + texto cifrado).
 * Todas se envían ya armadas (no pasan otra vez por el cifrado). El gatekeeper debe rechazar cualquier mensaje
 * cuya llave, IV o texto cifrado no sean íntegros o no correspondan a su llave pública y configuración.
 */
public final class HybridTests {
    private HybridTests() {}

    public static void generate(Context c, HttpRequest captured, List<TestCase> out) {
        Transport tr = c.transport;
        if (!c.on(Profile.M_JWE) || tr.env() == null || !tr.env().hasHybrid()) return;
        Hybrid.Config cfg = tr.env().hybrid;
        if (tr.paramsMode()) { paramTests(c, tr, cfg, captured, out); return; }
        String plain = c.body;
        if (plain.isEmpty()) return;
        HttpRequest logical = c.base;
        String k = cfg.keyName, iv = cfg.ivName;
        try {
            // Base: con los x-key/x-iv de la corrida (los del request capturado o nuevos)
            Hybrid.Sealed good = tr.sealBody(plain.getBytes(StandardCharsets.UTF_8), null);
            Hybrid.Session s = good.session();

            add(out, "Texto plano sin cifrar (sin " + k + "/" + iv + ")", plainWire(tr, logical, cfg), null,
                    "El gatekeeper no debe procesar mensajes sin cifrar");
            add(out, "Sin " + k, tr.place(logical, null, good.encIv(), good.ciphertext()), s, "Falta la llave de sesión");
            add(out, "Sin " + iv, tr.place(logical, good.encKey(), null, good.ciphertext()), s, "Falta el vector de inicialización");
            add(out, k + " vacío", tr.place(logical, "", good.encIv(), good.ciphertext()), s, "Llave de sesión vacía");
            add(out, iv + " vacío", tr.place(logical, good.encKey(), "", good.ciphertext()), s, "IV vacío");
            add(out, k + " no decodificable", tr.place(logical, "invalido-appsec!!", good.encIv(), good.ciphertext()), s, "Formato de llave inválido");
            add(out, k + " / " + iv + " intercambiados", tr.place(logical, good.encIv(), good.encKey(), good.ciphertext()), s, "Valores en la cabecera equivocada");

            // Otra llave AES válida envuelta con la llave correcta: el texto no corresponde a la llave
            Hybrid.Session other = Hybrid.newSession(cfg);
            Hybrid.Sealed otherKey = Hybrid.seal(plain.getBytes(StandardCharsets.UTF_8), cfg, other, cfg.serverPublicKey);
            add(out, k + " de otra sesión (no corresponde al cifrado)", tr.place(logical, otherKey.encKey(), good.encIv(), good.ciphertext()), s,
                    "La llave de sesión no descifra el mensaje");

            add(out, iv + " alterado (1 byte)", tr.place(logical, good.encKey(), cfg.encryptIv ? flipEncoded(good.encIv(), cfg) : flipEncoded(good.encIv(), cfg),
                    good.ciphertext()), s, cfg.cipher.contains("GCM") ? "Con GCM, un IV distinto invalida el tag" : "Con CBC/CTR, un IV distinto altera el texto descifrado");
            add(out, "Texto cifrado alterado (1 byte)", tr.place(logical, good.encKey(), good.encIv(), flipEncoded(good.ciphertext(), cfg)), s,
                    cfg.cipher.contains("GCM") ? "Integridad: GCM debe rechazar" : "Sin autenticación (CBC/CTR): revisar si el servidor detecta la manipulación");
            add(out, "Texto cifrado truncado", tr.place(logical, good.encKey(), good.encIv(), truncateEncoded(good.ciphertext(), cfg)), s, "Mensaje incompleto");

            byte[] shortIv = new byte[Math.max(4, cfg.ivBytes / 2)];
            add(out, iv + " de longitud incorrecta (" + shortIv.length + " bytes)", tr.place(logical, good.encKey(),
                    Hybrid.encode(shortIv, cfg.encoding), good.ciphertext()), s, "Longitud de IV no válida");

            Hybrid.Sealed wrongPub = Hybrid.seal(plain.getBytes(StandardCharsets.UTF_8), cfg, Hybrid.newSession(cfg), randomKey());
            add(out, k + " cifrada con otra llave pública", tr.place(logical, wrongPub.encKey(), wrongPub.encIv(), wrongPub.ciphertext()),
                    wrongPub.session(), "Solo debe aceptar llaves cifradas con su llave pública");

            if (cfg.content == Hybrid.ContentFormat.JWE_DIR) jweDirTests(tr, logical, cfg, plain, good, out);

            // La llave AES en el otro formato (binaria ↔ Base64): el backend debería aceptar solo el acordado
            Hybrid.Config otherFmt = cfg.copy();
            otherFmt.keyFormat = cfg.keyFormat == Hybrid.KeyFormat.BINARY ? Hybrid.KeyFormat.BASE64 : Hybrid.KeyFormat.BINARY;
            Hybrid.Session fs = Hybrid.newSession(otherFmt);
            Hybrid.Sealed fmt = Hybrid.seal(plain.getBytes(StandardCharsets.UTF_8), otherFmt, fs, cfg.serverPublicKey);
            TestCase ft = new TestCase(Profile.M_JWE, "HÍBRIDO", "cifrado híbrido", k + " con la llave AES en " + (otherFmt.keyFormat == Hybrid.KeyFormat.BASE64 ? "texto Base64" : "32 bytes binarios"),
                    tr.place(logical, fmt.encKey(), fmt.encIv(), fmt.ciphertext()), Expect.PROBE,
                    "Informativa: muestra qué formato de llave AES acepta el backend (bytes vs Base64)").wire(tr.place(logical, fmt.encKey(), fmt.encIv(), fmt.ciphertext()));
            ft.session = fs;
            out.add(ft);
        } catch (Exception e) {
            out.add(new TestCase(Profile.M_JWE, "HÍBRIDO", k, "(no se pudieron generar las pruebas)", logical, Expect.PROBE,
                    "Error de cifrado: " + e.getMessage()).wire(tr.withEnvHeaders(logical)));
        }
        // Reenvío del mensaje capturado tal cual (si venía cifrado)
        if (captured != null && tr.looksEncrypted(captured)) {
            TestCase t = new TestCase(Profile.M_JWE, "REPLAY", k + "/" + iv, "Reenvío del mensaje capturado (misma llave, IV y cifrado)",
                    captured, Expect.PROBE, "Si se acepta, no hay protección contra repetición (timestamp/nonce)")
                    .wire(tr.withEnvHeaders(captured));
            t.session = tr.capturedSession();
            out.add(t);
        }
    }

    /** Modo parámetros JWE: mismas ideas aplicadas a cada parámetro cifrado. */
    private static void paramTests(Context c, Transport tr, Hybrid.Config cfg, HttpRequest captured, List<TestCase> out) {
        HttpRequest logical = c.base;
        String k = cfg.keyName, iv = cfg.ivName;
        try {
            Hybrid.Sealed base = tr.sealBody(new byte[0], null); // x-key/x-iv de la corrida (capturados o nuevos)
            Hybrid.Session s = base.session();
            String ek = base.encKey(), ei = base.encIv();
            add(out, "Parámetros en claro (sin " + k + "/" + iv + ")", tr.withEnvHeaders(logical), null, "El gatekeeper no debe aceptar parámetros sin cifrar");
            add(out, "Sin " + k, tr.sealParams(logical, s, null, ei, null, null), s, "Falta la llave de sesión");
            add(out, "Sin " + iv, tr.sealParams(logical, s, ek, null, null, null), s, "Falta el IV");
            add(out, iv + " alterado (1 byte)", tr.sealParams(logical, s, ek, flipEncoded(ei, cfg), null, null), s, "El IV de " + iv + " debe ser el mismo del JWE");
            Hybrid.Session other = Hybrid.newSession(cfg);
            add(out, k + " de otra sesión", tr.sealParams(logical, s, Hybrid.wrapKey(cfg, other, cfg.serverPublicKey, null), ei, null, null), s,
                    "La llave de sesión no descifra los parámetros");
            byte[] otherIv = new byte[12];
            new java.security.SecureRandom().nextBytes(otherIv);
            add(out, "IV de los JWE distinto de " + iv, tr.sealParams(logical, s, ek, ei, jwe -> {
                try { return Jwe.encryptDir(Jwe.decryptDir(jwe, s.key(), null, null), s.key(), otherIv, null); } catch (Exception e) { return jwe; }
            }, null), s, "El gatekeeper debe exigir el mismo IV en el JWE y en " + iv);
            add(out, "Header de los JWE {\"alg\":\"dir\",\"enc\":\"A128GCM\"}", tr.sealParams(logical, s, ek, ei, jwe -> {
                String[] p = jwe.split("\\.", -1);
                return Jwe.b64url("{\"alg\":\"dir\",\"enc\":\"A128GCM\"}".getBytes(StandardCharsets.UTF_8)) + "." + p[1] + "." + p[2] + "." + p[3] + "." + p[4];
            }, null), s, "Solo debe aceptar alg=dir y enc=A256GCM");
            add(out, "Tag de los JWE alterado", tr.sealParams(logical, s, ek, ei, jwe -> {
                String[] p = jwe.split("\\.", -1);
                return p[0] + "." + p[1] + "." + p[2] + "." + p[3] + "." + flipB64(p[4]);
            }, null), s, "Integridad: el tag no coincide");
            add(out, "Ciphertext de los JWE alterado", tr.sealParams(logical, s, ek, ei, jwe -> flipEncoded(jwe, cfg), null), s, "Integridad: GCM debe rechazar");
        } catch (Exception e) {
            out.add(new TestCase(Profile.M_JWE, "HÍBRIDO", k, "(no se pudieron generar las pruebas)", logical, Expect.PROBE,
                    "Error de cifrado: " + e.getMessage()).wire(tr.withEnvHeaders(logical)));
        }
        if (captured != null && tr.looksEncrypted(captured)) {
            TestCase t = new TestCase(Profile.M_JWE, "REPLAY", k + "/" + iv, "Reenvío del mensaje capturado (misma llave, IV y JWE)",
                    captured, Expect.PROBE, "Si se acepta, no hay protección contra repetición (timestamp/nonce)").wire(tr.withEnvHeaders(captured));
            t.session = tr.capturedSession();
            out.add(t);
        }
    }

    private static void add(List<TestCase> out, String payload, HttpRequest wire, Hybrid.Session s, String note) {
        TestCase t = new TestCase(Profile.M_JWE, "HÍBRIDO", "cifrado híbrido", payload, wire, Expect.REJECT, note).wire(wire);
        t.session = s;
        out.add(t);
    }

    /** Texto plano en la misma ubicación donde iría el cifrado, sin x-key/x-iv. */
    private static HttpRequest plainWire(Transport tr, HttpRequest logical, Hybrid.Config cfg) {
        return tr.place(logical, null, null, logical.bodyToString());
    }

    /** Pruebas del JWE dir/A256GCM: IV distinto de x-iv, header alterado o con otro alg/enc, partes manipuladas. */
    private static void jweDirTests(Transport tr, HttpRequest logical, Hybrid.Config cfg, String plain, Hybrid.Sealed good, List<TestCase> out) throws Exception {
        Hybrid.Session s = good.session();
        String[] p = good.ciphertext().split("\\.", -1);
        // IV del JWE distinto del de x-iv (misma llave)
        byte[] otherIv = new byte[12];
        new java.security.SecureRandom().nextBytes(otherIv);
        String jweOtherIv = Jwe.encryptDir(plain, s.key(), otherIv, null);
        add(out, "IV del JWE distinto de " + cfg.ivName, tr.place(logical, good.encKey(), good.encIv(), jweOtherIv), s,
                "El gatekeeper debe exigir que el IV del JWE sea el mismo de " + cfg.ivName);
        // Header con otro alg/enc (sin recifrar: el AAD cambia)
        for (String h : List.of("{\"alg\":\"dir\",\"enc\":\"A128GCM\"}", "{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\"}", "{\"alg\":\"none\",\"enc\":\"A256GCM\"}")) {
            String forged = Jwe.b64url(h.getBytes(StandardCharsets.UTF_8)) + "." + p[1] + "." + p[2] + "." + p[3] + "." + p[4];
            add(out, "Header del JWE " + h, tr.place(logical, good.encKey(), good.encIv(), forged), s, "Solo debe aceptar alg=dir y enc=A256GCM");
        }
        add(out, "Tag del JWE alterado", tr.place(logical, good.encKey(), good.encIv(), p[0] + "." + p[1] + "." + p[2] + "." + p[3] + "." + flipB64(p[4])), s,
                "Integridad: el tag de 128 bits no coincide");
        add(out, "Tag del JWE truncado (96 bits)", tr.place(logical, good.encKey(), good.encIv(),
                p[0] + "." + p[1] + "." + p[2] + "." + p[3] + "." + Jwe.b64url(java.util.Arrays.copyOf(Jwe.b64urlDecode(p[4]), 12))), s,
                "Solo debe aceptar tags de 128 bits");
        add(out, "JWE con clave cifrada no vacía (alg=dir)", tr.place(logical, good.encKey(), good.encIv(),
                p[0] + "." + Jwe.b64url(new byte[]{1, 2, 3, 4}) + "." + p[2] + "." + p[3] + "." + p[4]), s,
                "Con alg=dir la segunda parte del JWE debe ir vacía");
    }

    private static String flipB64(String b64) {
        byte[] b = Jwe.b64urlDecode(b64);
        if (b.length == 0) return "AAAA";
        b[b.length / 2] ^= 0x01;
        return Jwe.b64url(b);
    }

    static String flipEncoded(String v, Hybrid.Config c) {
        if (Jwe.looksLikeJwe(v)) {
            String[] p = v.split("\\.", -1);
            return p[0] + "." + p[1] + "." + p[2] + "." + flipB64(p[3]) + "." + p[4];
        }
        byte[] b = Hybrid.decode(v, c.encoding);
        if (b.length == 0) return v;
        b[b.length / 2] ^= 0x01;
        return Hybrid.encode(b, c.encoding);
    }

    static String truncateEncoded(String v, Hybrid.Config c) {
        if (Jwe.looksLikeJwe(v)) {
            String[] p = v.split("\\.", -1);
            return p[0] + "." + p[1] + "." + p[2] + "." + p[3];
        }
        byte[] b = Hybrid.decode(v, c.encoding);
        int n = Math.max(1, b.length - Math.max(1, Math.min(16, b.length / 2)));
        return Hybrid.encode(java.util.Arrays.copyOf(b, n), c.encoding);
    }

    private static PublicKey randomKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair().getPublic();
    }
}
