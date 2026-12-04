package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;
import com.blackcore.appsecsweep.core.Transport;
import com.blackcore.appsecsweep.crypto.Hybrid;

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
        String plain = c.body;
        if (plain.isEmpty()) return;
        HttpRequest logical = c.base;
        String k = cfg.keyName, iv = cfg.ivName;
        try {
            Hybrid.Sealed good = Hybrid.seal(plain, cfg);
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

            if (!"RSA1_5".equals(cfg.keyWrap)) {
                Hybrid.Config pk1 = cfg.copy();
                pk1.keyWrap = "RSA1_5";
                Hybrid.Sealed v15 = Hybrid.seal(plain.getBytes(StandardCharsets.UTF_8), pk1, Hybrid.newSession(pk1), cfg.serverPublicKey);
                add(out, k + " con RSA PKCS#1 v1.5 (no configurado)", tr.place(logical, v15.encKey(), v15.encIv(), v15.ciphertext()), v15.session(),
                        "Aceptar PKCS#1 v1.5 expone a ataques tipo Bleichenbacher; debe usar solo " + cfg.keyWrap);
            }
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

    private static void add(List<TestCase> out, String payload, HttpRequest wire, Hybrid.Session s, String note) {
        TestCase t = new TestCase(Profile.M_JWE, "HÍBRIDO", "cifrado híbrido", payload, wire, Expect.REJECT, note).wire(wire);
        t.session = s;
        out.add(t);
    }

    /** Texto plano en la misma ubicación donde iría el cifrado, sin x-key/x-iv. */
    private static HttpRequest plainWire(Transport tr, HttpRequest logical, Hybrid.Config cfg) {
        return tr.place(logical, null, null, logical.bodyToString());
    }

    static String flipEncoded(String v, Hybrid.Config c) {
        byte[] b = Hybrid.decode(v, c.encoding);
        if (b.length == 0) return v;
        b[b.length / 2] ^= 0x01;
        return Hybrid.encode(b, c.encoding);
    }

    static String truncateEncoded(String v, Hybrid.Config c) {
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
