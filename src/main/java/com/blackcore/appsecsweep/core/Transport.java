package com.blackcore.appsecsweep.core;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.crypto.Jwe;
import com.blackcore.appsecsweep.util.Json;

import java.security.GeneralSecurityException;
import java.util.*;

/**
 * Capa de transporte: convierte el request "lógico" (texto plano) al formato del cable
 * (JWE en el cuerpo, crudo o dentro de un campo JSON) y descifra las respuestas.
 * Sin ambiente JWE, no transforma nada.
 */
public final class Transport {

    private final Environment env;
    /** Cuerpo original del cable (para conservar otros campos del envoltorio JSON). */
    private Object jsonWrapper;

    public Transport(Environment env) { this.env = env; }

    public boolean active() { return env != null && env.hasJwe(); }

    public Environment env() { return env; }

    /** Intenta obtener el texto plano del cuerpo capturado. Devuelve null si no se pudo. */
    public String unwrapRequestBody(String body) {
        if (!active() || body == null || body.isBlank()) return null;
        try {
            if (env.format == Environment.JweFormat.RAW && Jwe.looksLikeJwe(body)) return Jwe.decrypt(body, env.jwe);
            if (Json.looksLikeJson(body)) {
                Object root = Json.parse(body);
                jsonWrapper = root;
                Object v = fieldValue(root);
                if (v instanceof String s && Jwe.looksLikeJwe(s)) return Jwe.decrypt(s, env.jwe);
                // Si no está en el campo configurado, se busca en cualquier campo del JSON
                String any = findJwe(root);
                if (any != null) return Jwe.decrypt(any, env.jwe);
            }
        } catch (Exception ignored) {
            // La llave privada del cliente normalmente no descifra lo que va al gatekeeper; se pedirá el texto plano.
        }
        return null;
    }

    /** Request listo para enviar: cifra el cuerpo si corresponde y agrega cabeceras del ambiente. */
    public HttpRequest toWire(HttpRequest logical) throws GeneralSecurityException {
        HttpRequest r = withEnvHeaders(logical);
        if (!active() || !env.encryptRequest) return r;
        String body = r.bodyToString();
        if (body == null || body.isEmpty()) return r;
        return r.withBody(wrap(Jwe.encrypt(body, env.jwe)));
    }

    public HttpRequest withEnvHeaders(HttpRequest r) {
        if (env == null) return r;
        for (Map.Entry<String, String> h : env.headers.entrySet()) r = r.withHeader(h.getKey(), h.getValue());
        return r;
    }

    /** Coloca un JWE compacto en el formato del ambiente. */
    public String wrap(String compact) {
        if (env.format == Environment.JweFormat.RAW) return compact;
        Object root = jsonWrapper instanceof Map<?, ?> ? jsonWrapper : buildEmpty();
        try {
            return Json.write(Json.with(root, fieldPath(), compact));
        } catch (RuntimeException e) {
            return Json.write(Json.with(buildEmpty(), fieldPath(), compact));
        }
    }

    /** Ruta del campo JWE: "data" o anidado "payload.data". */
    private List<Object> fieldPath() {
        return new ArrayList<>(Arrays.asList((Object[]) env.jsonField.split("\\.")));
    }

    /** Envoltorio vacío con los objetos intermedios de la ruta. */
    private Object buildEmpty() {
        Map<String, Object> root = new LinkedHashMap<>();
        Map<String, Object> cur = root;
        String[] parts = env.jsonField.split("\\.");
        for (int i = 0; i < parts.length - 1; i++) {
            Map<String, Object> next = new LinkedHashMap<>();
            cur.put(parts[i], next);
            cur = next;
        }
        return root;
    }

    private Object fieldValue(Object root) {
        try { return Json.get(root, fieldPath()); } catch (RuntimeException e) { return null; }
    }

    /** Descifra la respuesta si trae JWE (crudo o en cualquier campo JSON). Devuelve null si no aplica. */
    public String plainResponse(String body) {
        if (!active() || !env.decryptResponse || body == null || body.isBlank()) return null;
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

    private static String findJwe(Object o) {
        if (o instanceof String s && Jwe.looksLikeJwe(s)) return s;
        if (o instanceof Map<?, ?> m) for (Object v : m.values()) { String f = findJwe(v); if (f != null) return f; }
        if (o instanceof List<?> l) for (Object v : l) { String f = findJwe(v); if (f != null) return f; }
        return null;
    }
}
