package com.blackcore.appsecsweep.core;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.crypto.Hybrid;
import com.blackcore.appsecsweep.crypto.Jwe;
import com.blackcore.appsecsweep.util.Json;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.*;

/**
 * Capa de transporte: convierte el request "lógico" (texto plano en el cuerpo) al formato del cable y descifra respuestas.
 * - JWE compacto: en el cuerpo crudo o en un campo JSON.
 * - Híbrido: llave AES + IV por request; x-key/x-iv en cabeceras o query; cifrado en body, campo JSON, query o form.
 * Sin ambiente con cifrado, solo agrega las cabeceras del ambiente.
 * Convención: en el request lógico el texto plano SIEMPRE va en el cuerpo (aunque en el cable viaje en un parámetro),
 * así los módulos de fuzzing (JSON, marcadores…) trabajan igual con cualquier ubicación.
 */
public final class Transport {

    /** Request listo para el cable + la sesión de cifrado usada (para descifrar su respuesta). */
    public record Wire(HttpRequest request, Hybrid.Session session) {}

    private final Environment env;
    /** Cuerpo/envoltorio original del cable (para conservar otros campos). */
    private Object jsonWrapper;
    private String formWrapper;
    /** Sesión del request capturado (si se pudo recuperar). */
    private Hybrid.Session capturedSession;

    public Transport(Environment env) { this.env = env; }

    public boolean active() { return env != null && env.hasCrypto(); }
    public boolean hybrid() { return env != null && env.hasHybrid(); }
    public Environment env() { return env; }
    public Hybrid.Session capturedSession() { return capturedSession; }

    // ======================================================================
    // Request capturado → texto plano
    // ======================================================================

    /** ¿El request capturado viene cifrado según el esquema del ambiente? */
    public boolean looksEncrypted(HttpRequest captured) {
        if (!active()) return false;
        if (hybrid()) return carrierValue(captured, env.hybrid.keyName) != null || cipherValue(captured) != null && Hybrid.looksEncoded(cipherValue(captured), env.hybrid.encoding);
        String body = captured.bodyToString();
        return body != null && (Jwe.looksLikeJwe(body) || body.contains("eyJ"));
    }

    /** Intenta obtener el texto plano del request capturado. Devuelve null si no se pudo. */
    public String unwrap(HttpRequest captured) {
        if (!active()) return null;
        if (!hybrid()) return unwrapRequestBody(captured.bodyToString());
        Hybrid.Config c = env.hybrid;
        try {
            String encKey = carrierValue(captured, c.keyName);
            String encIv = carrierValue(captured, c.ivName);
            String ct = cipherValue(captured);
            if (encKey == null || encIv == null || ct == null) return null;
            java.security.PrivateKey pk = c.capturePrivateKey != null ? c.capturePrivateKey : c.clientPrivateKey;
            Hybrid.Session s = Hybrid.recover(encKey, encIv, c, pk);
            String plain = Hybrid.open(ct, c, s);
            capturedSession = s;
            return plain;
        } catch (Exception e) {
            return null; // normalmente la llave de x-key es del gatekeeper: se pedirá el texto plano
        }
    }

    /** Request lógico: sin x-key/x-iv ni el parámetro cifrado, con el texto plano en el cuerpo. */
    public HttpRequest logicalFrom(HttpRequest captured, String plaintext) {
        HttpRequest r = captured;
        if (hybrid()) {
            Hybrid.Config c = env.hybrid;
            cipherValue(captured); // guarda envoltorios JSON/form
            if (c.carrier == Hybrid.Carrier.HEADER) r = r.withRemovedHeader(c.keyName).withRemovedHeader(c.ivName);
            else r = r.withPath(setQueryParam(setQueryParam(r.path(), c.keyName, null), c.ivName, null));
            if (c.placement == Hybrid.Placement.QUERY_PARAM) r = r.withPath(setQueryParam(r.path(), c.field, null));
        } else if (active() && Json.looksLikeJson(captured.bodyToString())) {
            try { jsonWrapper = Json.parse(captured.bodyToString()); } catch (Exception ignored) { }
        }
        return plaintext == null ? r : r.withBody(plaintext);
    }

    /** JWE: texto plano del cuerpo capturado (compatibilidad). */
    public String unwrapRequestBody(String body) {
        if (env == null || !env.hasJwe() || body == null || body.isBlank()) return null;
        try {
            if (env.format == Environment.JweFormat.RAW && Jwe.looksLikeJwe(body)) return Jwe.decrypt(body, env.jwe);
            if (Json.looksLikeJson(body)) {
                Object root = Json.parse(body);
                jsonWrapper = root;
                Object v = fieldValue(root, env.jsonField);
                if (v instanceof String s && Jwe.looksLikeJwe(s)) return Jwe.decrypt(s, env.jwe);
                String any = findJwe(root);
                if (any != null) return Jwe.decrypt(any, env.jwe);
            }
        } catch (Exception ignored) {
            // La llave privada del cliente normalmente no descifra lo que va al gatekeeper; se pedirá el texto plano.
        }
        return null;
    }

    // ======================================================================
    // Texto plano → cable
    // ======================================================================

    /** Cifra el request lógico con una sesión nueva. */
    public Wire seal(HttpRequest logical) throws GeneralSecurityException {
        HttpRequest r = withEnvHeaders(logical);
        if (!active()) return new Wire(r, null);
        String body = r.bodyToString();
        if (hybrid()) {
            if (body == null || body.isEmpty()) return new Wire(r, null);
            Hybrid.Sealed s = Hybrid.seal(body, env.hybrid);
            return new Wire(place(logical, s.encKey(), s.encIv(), s.ciphertext()), s.session());
        }
        if (!env.encryptRequest || body == null || body.isEmpty()) return new Wire(r, null);
        return new Wire(r.withBody(wrap(Jwe.encrypt(body, env.jwe))), null);
    }

    /** Compatibilidad: solo el request. */
    public HttpRequest toWire(HttpRequest logical) throws GeneralSecurityException { return seal(logical).request(); }

    /**
     * Híbrido: arma el request del cable con valores dados (las pruebas del gatekeeper los alteran).
     * encKey/encIv/ct = null → se omite ese elemento.
     */
    public HttpRequest place(HttpRequest logical, String encKey, String encIv, String ct) {
        Hybrid.Config c = env.hybrid;
        HttpRequest r = withEnvHeaders(logical);
        if (c.carrier == Hybrid.Carrier.HEADER) {
            r = encKey == null ? r.withRemovedHeader(c.keyName) : r.withHeader(c.keyName, encKey);
            r = encIv == null ? r.withRemovedHeader(c.ivName) : r.withHeader(c.ivName, encIv);
        } else {
            r = r.withPath(setQueryParam(setQueryParam(r.path(), c.keyName, encKey), c.ivName, encIv));
        }
        switch (c.placement) {
            case BODY_RAW -> r = r.withBody(ct == null ? "" : ct);
            case BODY_JSON_FIELD -> r = r.withBody(ct == null ? "{}" : wrapJson(ct, c.field));
            case QUERY_PARAM -> r = r.withBody("").withRemovedHeader("Content-Type").withPath(setQueryParam(r.path(), c.field, ct));
            case FORM_PARAM -> {
                String form = formWrapper != null ? formWrapper : "";
                String v = ct == null ? null : URLEncoder.encode(ct, StandardCharsets.UTF_8);
                r = r.withHeader("Content-Type", "application/x-www-form-urlencoded").withBody(setFormParam(form, c.field, v));
            }
        }
        return r;
    }

    public HttpRequest withEnvHeaders(HttpRequest r) {
        if (env == null) return r;
        for (Map.Entry<String, String> h : env.headers.entrySet()) r = r.withHeader(h.getKey(), h.getValue());
        return r;
    }

    /** JWE: coloca un JWE compacto en el formato del ambiente. */
    public String wrap(String compact) {
        if (env.format == Environment.JweFormat.RAW) return compact;
        return wrapJson(compact, env.jsonField);
    }

    private String wrapJson(String value, String field) {
        Object root = jsonWrapper instanceof Map<?, ?> ? jsonWrapper : buildEmpty(field);
        try {
            return Json.write(Json.with(root, path(field), value));
        } catch (RuntimeException e) {
            return Json.write(Json.with(buildEmpty(field), path(field), value));
        }
    }

    // ======================================================================
    // Respuesta → texto plano
    // ======================================================================

    /** Descifra la respuesta (JWE en cualquier campo, o híbrido según el modo). null = no aplica. */
    public String plainResponse(String body, Map<String, String> headersLower, Hybrid.Session session) {
        if (!active() || body == null || body.isBlank()) return null;
        if (!hybrid()) return plainResponse(body);
        Hybrid.Config c = env.hybrid;
        if (c.responseMode == Hybrid.ResponseMode.NONE) return null;
        String ct = responseCipher(body, c);
        if (ct == null) return null;
        try {
            Hybrid.Session s = session;
            if (c.responseMode == Hybrid.ResponseMode.RESPONSE_HEADERS && headersLower != null) {
                String k = headersLower.get(c.keyName.toLowerCase(Locale.ROOT));
                String iv = headersLower.get(c.ivName.toLowerCase(Locale.ROOT));
                if (k != null && iv != null) s = Hybrid.recover(k, iv, c, c.clientPrivateKey);
            }
            if (s == null) return null;
            return Hybrid.open(ct, c, s);
        } catch (Exception e) {
            return "[No se pudo descifrar la respuesta: " + e.getClass().getSimpleName() + (e.getMessage() == null ? "" : ": " + e.getMessage()) + "]";
        }
    }

    /** JWE (compatibilidad). */
    public String plainResponse(String body) {
        if (env == null || !env.hasJwe() || !env.decryptResponse || body == null || body.isBlank()) return null;
        try {
            if (Jwe.looksLikeJwe(body)) return Jwe.decrypt(body, env.jwe);
            if (Json.looksLikeJson(body)) {
                String found = findJwe(Json.parse(body));
                if (found != null) return Jwe.decrypt(found, env.jwe);
            }
        } catch (Exception e) {
            return "[No se pudo descifrar la respuesta: " + e.getMessage() + "]";
        }
        return null;
    }

    private static String responseCipher(String body, Hybrid.Config c) {
        String t = body.trim();
        if (t.startsWith("\"") && t.endsWith("\"")) t = t.substring(1, t.length() - 1);
        if (Hybrid.looksEncoded(t, c.encoding)) return t;
        if (!Json.looksLikeJson(t)) return null;
        try {
            Object root = Json.parse(t);
            if (c.responseField != null && !c.responseField.isBlank()) {
                Object v = fieldValue(root, c.responseField);
                return v instanceof String s ? s : null;
            }
            return longestEncoded(root, c.encoding, null);
        } catch (Exception e) {
            return null;
        }
    }

    private static String longestEncoded(Object o, Hybrid.Encoding e, String best) {
        if (o instanceof String s && s.length() >= 24 && Hybrid.looksEncoded(s, e) && (best == null || s.length() > best.length())) return s;
        if (o instanceof Map<?, ?> m) for (Object v : m.values()) best = longestEncoded(v, e, best);
        if (o instanceof List<?> l) for (Object v : l) best = longestEncoded(v, e, best);
        return best;
    }

    // ======================================================================
    // Utilidades
    // ======================================================================

    private String carrierValue(HttpRequest r, String name) {
        if (env.hybrid.carrier == Hybrid.Carrier.HEADER) return r.headerValue(name);
        return queryParam(r.path(), name);
    }

    /** Valor cifrado del request capturado según la ubicación configurada (guarda el envoltorio). */
    private String cipherValue(HttpRequest r) {
        Hybrid.Config c = env.hybrid;
        String body = r.bodyToString();
        switch (c.placement) {
            case BODY_RAW -> { return body == null || body.isBlank() ? null : body.trim(); }
            case BODY_JSON_FIELD -> {
                if (!Json.looksLikeJson(body)) return null;
                try {
                    Object root = Json.parse(body);
                    jsonWrapper = root;
                    Object v = fieldValue(root, c.field);
                    return v instanceof String s ? s : null;
                } catch (Exception e) { return null; }
            }
            case QUERY_PARAM -> { return queryParam(r.path(), c.field); }
            case FORM_PARAM -> {
                formWrapper = body == null ? "" : body;
                return formParam(formWrapper, c.field);
            }
        }
        return null;
    }

    static String queryParam(String path, String name) {
        int q = path.indexOf('?');
        if (q < 0) return null;
        return formParam(path.substring(q + 1), name);
    }

    static String formParam(String qs, String name) {
        for (String kv : qs.split("&")) {
            int eq = kv.indexOf('=');
            String k = eq < 0 ? kv : kv.substring(0, eq);
            if (decode(k).equals(name)) return eq < 0 ? "" : decode(kv.substring(eq + 1));
        }
        return null;
    }

    /** Pone (o quita, con value null) un parámetro de query. El valor se codifica para URL. */
    static String setQueryParam(String path, String name, String value) {
        int q = path.indexOf('?');
        String base = q < 0 ? path : path.substring(0, q);
        String qs = q < 0 ? "" : path.substring(q + 1);
        String enc = value == null ? null : URLEncoder.encode(value, StandardCharsets.UTF_8);
        String out = setFormParam(qs, name, enc);
        return out.isEmpty() ? base : base + "?" + out;
    }

    /** value ya codificado; null = quitar. */
    static String setFormParam(String qs, String name, String encodedValue) {
        List<String> parts = new ArrayList<>();
        boolean done = false;
        if (!qs.isEmpty()) for (String kv : qs.split("&")) {
            int eq = kv.indexOf('=');
            String k = eq < 0 ? kv : kv.substring(0, eq);
            if (!done && decode(k).equals(name)) {
                done = true;
                if (encodedValue != null) parts.add(k + "=" + encodedValue);
            } else parts.add(kv);
        }
        if (!done && encodedValue != null) parts.add(URLEncoder.encode(name, StandardCharsets.UTF_8) + "=" + encodedValue);
        return String.join("&", parts);
    }

    private static String decode(String s) {
        try { return URLDecoder.decode(s, StandardCharsets.UTF_8); } catch (Exception e) { return s; }
    }

    private static List<Object> path(String field) {
        return new ArrayList<>(Arrays.asList((Object[]) field.split("\\.")));
    }

    private static Object buildEmpty(String field) {
        Map<String, Object> root = new LinkedHashMap<>();
        Map<String, Object> cur = root;
        String[] parts = field.split("\\.");
        for (int i = 0; i < parts.length - 1; i++) {
            Map<String, Object> next = new LinkedHashMap<>();
            cur.put(parts[i], next);
            cur = next;
        }
        return root;
    }

    private static Object fieldValue(Object root, String field) {
        try { return Json.get(root, path(field)); } catch (RuntimeException e) { return null; }
    }

    private static String findJwe(Object o) {
        if (o instanceof String s && Jwe.looksLikeJwe(s)) return s;
        if (o instanceof Map<?, ?> m) for (Object v : m.values()) { String f = findJwe(v); if (f != null) return f; }
        if (o instanceof List<?> l) for (Object v : l) { String f = findJwe(v); if (f != null) return f; }
        return null;
    }
}
