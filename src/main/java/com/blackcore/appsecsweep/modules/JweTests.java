package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Environment;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;
import com.blackcore.appsecsweep.crypto.Jwe;
import com.blackcore.appsecsweep.crypto.Pem;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.*;

/**
 * Pruebas del gatekeeper JWE. Todas se envían ya en formato de cable (no pasan otra vez por el cifrado).
 * El gatekeeper debe rechazar: texto plano, JWE manipulado, llave equivocada, alg/enc no configurados, kid alterado.
 */
public final class JweTests {
    private JweTests() {}

    public static void generate(Context c, HttpRequest capturedWire, List<TestCase> out) {
        if (!c.on(Profile.M_JWE) || c.transport.env() == null || !c.transport.env().hasJwe()) return;
        Environment env = c.transport.env();
        Jwe.Params prm = env.jwe;
        HttpRequest base = c.transport.withEnvHeaders(c.base);
        String plain = c.body;
        if (plain.isEmpty()) return;

        try {
            // 1) Texto plano sin cifrar
            add(out, "Texto plano sin cifrar", base, "El gatekeeper no debe aceptar mensajes sin cifrar");

            String good = Jwe.encrypt(plain, prm);
            String[] p = good.split("\\.", -1);

            // 2) Ciphertext alterado
            add(out, "Ciphertext alterado", base.withBody(c.transport.wrap(p[0] + "." + p[1] + "." + p[2] + "." + flip(p[3]) + "." + p[4])),
                    "Integridad: un cambio en el ciphertext debe invalidar el tag");
            // 3) Tag alterado
            add(out, "Tag de autenticación alterado", base.withBody(c.transport.wrap(p[0] + "." + p[1] + "." + p[2] + "." + p[3] + "." + flip(p[4]))),
                    "Integridad: el tag no coincide");
            // 4) Encabezado alterado (AAD) sin recifrar
            Map<String, Object> h = Jwe.header(good);
            h.put("appsec", "1");
            String fakeHeader = Jwe.b64url(com.blackcore.appsecsweep.util.Json.write(h).getBytes(StandardCharsets.UTF_8));
            add(out, "Encabezado protegido alterado", base.withBody(c.transport.wrap(fakeHeader + "." + p[1] + "." + p[2] + "." + p[3] + "." + p[4])),
                    "El encabezado protegido es AAD: si cambia, debe fallar");
            // 5) alg none
            Map<String, Object> none = new LinkedHashMap<>();
            none.put("alg", "none");
            none.put("enc", prm.enc);
            String noneHeader = Jwe.b64url(com.blackcore.appsecsweep.util.Json.write(none).getBytes(StandardCharsets.UTF_8));
            add(out, "alg: none", base.withBody(c.transport.wrap(noneHeader + ".." + p[2] + "." + p[3] + "." + p[4])),
                    "No debe aceptar alg none");
            // 6) Llave pública equivocada
            PublicKey wrong = env.wrongPublicKey != null ? Pem.publicKey(env.wrongPublicKey) : randomKey();
            Jwe.Params wp = copy(prm);
            wp.publicKey = wrong;
            if ("dir".equals(prm.alg)) {
                wp.sharedSecret = new byte[prm.sharedSecret.length];
                new java.security.SecureRandom().nextBytes(wp.sharedSecret);
            }
            add(out, "dir".equals(prm.alg) ? "Cifrado con secreto incorrecto" : "Cifrado con llave pública incorrecta", base.withBody(c.transport.wrap(Jwe.encrypt(plain, wp))),
                    "Solo debe descifrar lo cifrado con su llave pública");
            // 7) Algoritmos no configurados (downgrade)
            if (!"dir".equals(prm.alg)) {
                for (String alg : List.of("RSA1_5", "RSA-OAEP", "RSA-OAEP-256")) {
                    if (alg.equals(prm.alg)) continue;
                    Jwe.Params ap = copy(prm);
                    ap.alg = alg;
                    add(out, "alg " + alg + " (no configurado)", base.withBody(c.transport.wrap(Jwe.encrypt(plain, ap))),
                            alg.equals("RSA1_5") ? "Downgrade a RSA1_5 (vulnerable a Bleichenbacher)" : "Solo debe aceptar el alg configurado (" + prm.alg + ")");
                }
            }
            for (String enc : List.of("A128CBC-HS256", "A128GCM")) {
                if (enc.equals(prm.enc)) continue;
                Jwe.Params ep = copy(prm);
                ep.enc = enc;
                add(out, "enc " + enc + " (no configurado)", base.withBody(c.transport.wrap(Jwe.encrypt(plain, ep))),
                        "Solo debe aceptar el enc configurado (" + prm.enc + ")");
            }
            // 8) kid alterado
            if (prm.kid != null && !prm.kid.isBlank()) {
                for (String kid : List.of("invalido-appsec", "../../../../dev/null", "' OR '1'='1")) {
                    Jwe.Params kp = copy(prm);
                    kp.kid = kid;
                    add(out, "kid = " + kid, base.withBody(c.transport.wrap(Jwe.encrypt(plain, kp))), "kid no reconocido");
                }
            }
            // 9) JWE truncado / vacío
            add(out, "JWE truncado (4 partes)", base.withBody(c.transport.wrap(p[0] + "." + p[1] + "." + p[2] + "." + p[3])), "Formato inválido");
            add(out, "JWE vacío", base.withBody(c.transport.wrap("")), "Formato inválido");
        } catch (Exception e) {
            out.add(new TestCase(Profile.M_JWE, "BODY", "JWE", "(no se pudieron generar pruebas)", base, Expect.PROBE,
                    "Error de cifrado: " + e.getMessage()).wire(base));
        }

        // 10) Reenvío del mismo mensaje capturado (replay)
        if (capturedWire != null && Jwe.looksLikeJwe(extract(capturedWire.bodyToString())))
            out.add(new TestCase(Profile.M_JWE, "REPLAY", "JWE", "Reenvío del JWE capturado", capturedWire, Expect.PROBE,
                    "Si se acepta, no hay protección contra repetición (jti/iat/nonce)").wire(c.transport.withEnvHeaders(capturedWire)));
    }

    private static void add(List<TestCase> out, String payload, HttpRequest wire, String note) {
        out.add(new TestCase(Profile.M_JWE, "BODY", "JWE", payload, wire, Expect.REJECT, note).wire(wire));
    }

    private static String extract(String body) {
        if (body == null) return "";
        int i = body.indexOf("eyJ");
        if (i < 0) return body;
        int j = i;
        while (j < body.length() && "\"', }\n\r".indexOf(body.charAt(j)) < 0) j++;
        return body.substring(i, j);
    }

    private static String flip(String b64) {
        if (b64.isEmpty()) return "AAAA";
        char ch = b64.charAt(b64.length() / 2);
        char n = ch == 'A' ? 'B' : 'A';
        return b64.substring(0, b64.length() / 2) + n + b64.substring(b64.length() / 2 + 1);
    }

    private static Jwe.Params copy(Jwe.Params p) {
        Jwe.Params c = new Jwe.Params();
        c.alg = p.alg; c.enc = p.enc; c.kid = p.kid; c.cty = p.cty;
        c.extraHeader = new LinkedHashMap<>(p.extraHeader);
        c.publicKey = p.publicKey; c.privateKey = p.privateKey; c.sharedSecret = p.sharedSecret;
        return c;
    }

    private static PublicKey randomKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair().getPublic();
    }
}
