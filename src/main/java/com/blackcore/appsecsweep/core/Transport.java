package com.blackcore.appsecsweep.core;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.crypto.CryptoLog;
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
 * Excepción, modo "parámetros como JWE" (PARAMS_JWE): el request lógico conserva cada parámetro en claro en su lugar
 * (query, form o JSON) y al enviarlo se cifra cada uno como JWE dir/A256GCM con la llave e IV de la sesión.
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
    /** Parámetros que venían cifrados como JWE en el request capturado (modo PARAMS_JWE). */
    private final List<String> detectedParams = new ArrayList<>();
    /** Log del último cifrado/descifrado (para mostrarlo en la ventana de descifrado). */
    private CryptoLog lastLog;
    /** Modo de sesión forzado para esta corrida (null = el del perfil). */
    private Hybrid.SessionMode sessionOverride;
    /** Sesión fija (modo CAPTURED): llave/IV y los x-key/x-iv exactos del request capturado. */
    private Hybrid.Session fixedSession;
    private String fixedEncKey, fixedEncIv;

    public Transport(Environment env) { this.env = env; }

    public boolean active() { return env != null && env.hasCrypto(); }
    public boolean hybrid() { return env != null && env.hasHybrid(); }
    public Environment env() { return env; }
    public Hybrid.Session capturedSession() { return capturedSession; }
    public Transport sessionMode(Hybrid.SessionMode m) { sessionOverride = m; return this; }

    /** Modo efectivo: el forzado en la corrida o el del perfil. */
    public Hybrid.SessionMode sessionMode() {
        if (!hybrid()) return Hybrid.SessionMode.RANDOM;
        return sessionOverride != null ? sessionOverride : env.hybrid.sessionMode;
    }

    public boolean capturedKeys() { return sessionMode() == Hybrid.SessionMode.CAPTURED; }

    /** ¿Ya se fijaron la llave/IV y los x-key/x-iv del request capturado? */
    public boolean hasFixedSession() { return fixedSession != null; }

    public Hybrid.Session fixedSession() { return fixedSession; }

    /** Fija la sesión: se reenviarán exactamente esos x-key/x-iv y se cifrará con esa llave/IV. */
    public void fix(Hybrid.Session s, String encKey, String encIv) {
        fixedSession = s;
        fixedEncKey = encKey == null ? null : encKey.trim();
        fixedEncIv = encIv == null ? null : encIv.trim();
    }

    /** Copia con el mismo ambiente, modo y sesión fija (para flujos y otras etapas de la corrida). */
    public Transport sameSession() {
        Transport t = new Transport(env);
        t.sessionOverride = sessionOverride;
        t.fixedSession = fixedSession; t.fixedEncKey = fixedEncKey; t.fixedEncIv = fixedEncIv;
        t.jsonWrapper = jsonWrapper; t.formWrapper = formWrapper;
        t.detectedParams.addAll(detectedParams);
        t.verbose = verbose;
        return t;
    }

    /** x-key / x-iv del request (según la ubicación configurada). */
    public String keyOf(HttpRequest r) { return hybrid() ? carrierValue(r, env.hybrid.keyName) : null; }
    public String ivOf(HttpRequest r) { return hybrid() ? carrierValue(r, env.hybrid.ivName) : null; }

    /**
     * Modo CAPTURED sin la llave privada del gatekeeper: se usa la llave AES que entrega el usuario (Base64/Base64URL,
     * binaria o como texto Base64 de 32 bytes) con los x-key/x-iv del request capturado. El IV sale de x-iv (en claro).
     */
    public void adoptCaptured(HttpRequest captured, String aesKey) throws GeneralSecurityException {
        Hybrid.Config c = env.hybrid;
        String k = keyOf(captured), iv = ivOf(captured);
        if (k == null || iv == null) throw new GeneralSecurityException("El request capturado no trae " + c.keyName + " y " + c.ivName);
        if (c.encryptIv) throw new GeneralSecurityException(c.ivName + " va cifrado con RSA: se necesita la llave privada del gatekeeper");
        byte[] raw;
        try { raw = com.blackcore.appsecsweep.crypto.B64.dec(aesKey); } catch (IllegalArgumentException e) { throw new GeneralSecurityException("La llave AES no es Base64 válido"); }
        byte[] key = Hybrid.aesKeyFrom(raw, c.keyBits / 8, null);
        byte[] ivb;
        try { ivb = Hybrid.decode(iv, c.encoding); } catch (IllegalArgumentException e) { throw new GeneralSecurityException(c.ivName + " no es Base64 válido"); }
        fix(new Hybrid.Session(key, ivb), k, iv);
    }

    /**
     * Sesión y x-key/x-iv para un request nuevo: los fijos (modo CAPTURED) o nuevos (modo RANDOM).
     * Devuelve {encKey, encIv} y la sesión en {@code out[0]}.
     */
    private String[] keysFor(Hybrid.Session[] out, CryptoLog log) throws GeneralSecurityException {
        Hybrid.Config c = env.hybrid;
        if (fixedSession != null) {
            out[0] = fixedSession;
            if (log != null) log.add(c.keyName + "/" + c.ivName + ": los del request capturado (línea base) · llave " + CryptoLog.fingerprint(fixedSession.key()));
            return new String[]{fixedEncKey, fixedEncIv};
        }
        Hybrid.Session s = Hybrid.newSession(c);
        out[0] = s;
        return new String[]{Hybrid.wrapKey(c, s, c.serverPublicKey, log), Hybrid.encodeIv(c, s, c.serverPublicKey, log)};
    }

    /** Cifra un cuerpo con la sesión de la corrida (fija o nueva): base de las pruebas del gatekeeper. */
    public Hybrid.Sealed sealBody(byte[] plaintext, CryptoLog log) throws GeneralSecurityException {
        Hybrid.Session[] s = new Hybrid.Session[1];
        String[] kv = keysFor(s, log);
        return new Hybrid.Sealed(kv[0], kv[1], Hybrid.encryptContent(plaintext, env.hybrid, s[0], log), s[0]);
    }

    public boolean paramsMode() { return hybrid() && env.hybrid.placement == Hybrid.Placement.PARAMS_JWE; }
    public List<String> detectedParams() { return Collections.unmodifiableList(detectedParams); }
    public CryptoLog lastLog() { return lastLog; }

    /** Texto plano del request lógico para mostrar (en modo parámetros: ruta con query + cuerpo). */
    public String plainView(HttpRequest logical) {
        if (logical == null) return null;
        String body = logical.bodyToString();
        if (!paramsMode()) return body;
        return logical.method() + " " + logical.path() + (body == null || body.isEmpty() ? "" : "\n\n" + body);
    }

    // ======================================================================
    // Request capturado → texto plano
    // ======================================================================

    /** ¿El request capturado viene cifrado según el esquema del ambiente? */
    public boolean looksEncrypted(HttpRequest captured) {
        if (!active()) return false;
        if (paramsMode()) return carrierValue(captured, env.hybrid.keyName) != null || !jweParams(captured).isEmpty();
        if (hybrid()) return carrierValue(captured, env.hybrid.keyName) != null || cipherValue(captured) != null && Hybrid.looksCipher(cipherValue(captured), env.hybrid);
        String body = captured.bodyToString();
        return body != null && (Jwe.looksLikeJwe(body) || body.contains("eyJ"));
    }

    /** Intenta obtener el texto plano del request capturado. Devuelve null si no se pudo. */
    public String unwrap(HttpRequest captured) {
        if (!active()) return null;
        if (!hybrid()) return unwrapRequestBody(captured.bodyToString());
        if (paramsMode()) {
            HttpRequest l = unwrapParams(captured);
            return l == null ? null : l.bodyToString();
        }
        Hybrid.Config c = env.hybrid;
        CryptoLog log = new CryptoLog("Descifrar request capturado " + captured.method() + " " + pathOnly(captured.path()));
        lastLog = log;
        try {
            String encKey = carrierValue(captured, c.keyName);
            String encIv = carrierValue(captured, c.ivName);
            String ct = cipherValue(captured);
            if (encKey == null || encIv == null || ct == null) {
                log.warn("Faltan " + c.keyName + ", " + c.ivName + " o el texto cifrado en el request");
                return null;
            }
            java.security.PrivateKey pk = c.capturePrivateKey != null ? c.capturePrivateKey : c.clientPrivateKey;
            Hybrid.Session s = Hybrid.recover(encKey, encIv, c, pk, log);
            String plain = Hybrid.open(ct, c, s, log);
            capturedSession = s;
            if (capturedKeys()) fix(s, encKey, encIv);
            return plain;
        } catch (Exception e) {
            log.add("No se pudo descifrar: " + e.getMessage());
            return null; // normalmente la llave de x-key es del gatekeeper: se pedirá el texto plano
        } finally {
            log.flush();
        }
    }

    /**
     * Modo parámetros JWE: request lógico con cada parámetro JWE descifrado en su lugar. null = no se pudo
     * (sin la llave privada del gatekeeper); en ese caso Engine pide los valores en claro.
     */
    public HttpRequest unwrapParams(HttpRequest captured) {
        Hybrid.Config c = env.hybrid;
        CryptoLog log = new CryptoLog("Descifrar parámetros JWE " + captured.method() + " " + pathOnly(captured.path()));
        lastLog = log;
        Map<String, String> enc = jweParams(captured);
        detectedParams.clear();
        detectedParams.addAll(enc.keySet());
        log.add("Parámetros cifrados detectados: " + (enc.isEmpty() ? "(ninguno)" : String.join(", ", enc.keySet())));
        try {
            String encKey = carrierValue(captured, c.keyName), encIv = carrierValue(captured, c.ivName);
            if (encKey == null || encIv == null || enc.isEmpty()) return null;
            java.security.PrivateKey pk = c.capturePrivateKey != null ? c.capturePrivateKey : c.clientPrivateKey;
            Hybrid.Session s = Hybrid.recover(encKey, encIv, c, pk, log);
            HttpRequest r = captured;
            for (Map.Entry<String, String> e : enc.entrySet()) {
                log.add("— " + e.getKey());
                r = setParam(r, e.getKey(), Jwe.decryptDir(e.getValue(), s.key(), s.iv(), log));
            }
            capturedSession = s;
            if (capturedKeys()) fix(s, encKey, encIv);
            return r;
        } catch (Exception e) {
            log.add("No se pudo descifrar: " + e.getMessage());
            return null;
        } finally {
            log.flush();
        }
    }

    /** Modo parámetros: aplica valores en claro ingresados por el usuario ("a=1&b=2" o JSON {"a":"1"}). */
    public HttpRequest withPlainParams(HttpRequest captured, String values) {
        HttpRequest r = captured;
        Map<String, String> m = new LinkedHashMap<>();
        String v = values == null ? "" : values.trim();
        if (Json.looksLikeJson(v)) {
            try {
                if (Json.parse(v) instanceof Map<?, ?> map) map.forEach((k, x) -> m.put(String.valueOf(k), x == null ? "" : String.valueOf(x)));
            } catch (Exception ignored) { }
        } else for (String kv : v.split("[&\\n]")) {
            int eq = kv.indexOf('=');
            if (eq > 0) m.put(kv.substring(0, eq).trim(), kv.substring(eq + 1).trim());
        }
        for (Map.Entry<String, String> e : m.entrySet()) { r = setParam(r, e.getKey(), e.getValue()); if (!detectedParams.contains(e.getKey())) detectedParams.add(e.getKey()); }
        return r;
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
            if (c.placement == Hybrid.Placement.PARAMS_JWE) return r; // los parámetros ya vienen en claro en su lugar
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

    /** Registrar el proceso criptográfico de cada request (Repeater, flujos). En escaneos se deja apagado. */
    private boolean verbose;
    public Transport verbose(boolean v) { verbose = v; return this; }

    /**
     * Modo parámetros JWE: cifra cada parámetro elegido como JWE dir/A256GCM con la llave e IV de la sesión
     * (el mismo IV de x-iv) y pone x-key/x-iv. {@code mutate} altera cada JWE (pruebas); encKey/encIv null = se omite.
     */
    public HttpRequest sealParams(HttpRequest logical, Hybrid.Session s, String encKey, String encIv,
                                  java.util.function.UnaryOperator<String> mutate, CryptoLog log) throws GeneralSecurityException {
        Hybrid.Config c = env.hybrid;
        HttpRequest r = withEnvHeaders(logical);
        List<String> targets = paramTargets(r);
        if (log != null) log.add("Parámetros a cifrar como JWE: " + (targets.isEmpty() ? "(ninguno encontrado)" : String.join(", ", targets)));
        int n = 0;
        for (String name : targets) {
            String v = getParam(r, name);
            if (v == null) continue;
            if (log != null) log.add("— " + name);
            String jwe = Jwe.encryptDir(v, s.key(), s.iv(), log);
            r = setParam(r, name, mutate == null ? jwe : mutate.apply(jwe));
            n++;
        }
        if (n > 1 && log != null) log.warn(n + " JWE comparten la misma llave e IV (" + c.ivName + "): en AES-GCM reutilizar el IV debilita el cifrado; confirmar que el backend lo exige");
        return carry(r, encKey, encIv);
    }

    /** Pone o quita x-key/x-iv según la ubicación configurada. */
    private HttpRequest carry(HttpRequest r, String encKey, String encIv) {
        Hybrid.Config c = env.hybrid;
        if (c.carrier == Hybrid.Carrier.HEADER) {
            r = encKey == null ? r.withRemovedHeader(c.keyName) : r.withHeader(c.keyName, encKey);
            return encIv == null ? r.withRemovedHeader(c.ivName) : r.withHeader(c.ivName, encIv);
        }
        return r.withPath(setQueryParam(setQueryParam(r.path(), c.keyName, encKey), c.ivName, encIv));
    }

    /** Cifra el request lógico con una sesión nueva. */
    public Wire seal(HttpRequest logical) throws GeneralSecurityException {
        HttpRequest r = withEnvHeaders(logical);
        if (!active()) return new Wire(r, null);
        String body = r.bodyToString();
        if (paramsMode()) {
            CryptoLog log = verbose ? new CryptoLog("Cifrar parámetros " + logical.method() + " " + pathOnly(logical.path())) : null;
            Hybrid.Session[] s = new Hybrid.Session[1];
            String[] kv = keysFor(s, log);
            HttpRequest w = sealParams(logical, s[0], kv[0], kv[1], null, log);
            if (log != null) { lastLog = log; log.flush(); }
            return new Wire(w, s[0]);
        }
        if (hybrid()) {
            if (body == null || body.isEmpty()) return new Wire(r, null);
            CryptoLog log = verbose ? new CryptoLog("Cifrar request " + logical.method() + " " + pathOnly(logical.path())) : null;
            Hybrid.Sealed s = sealBody(body.getBytes(StandardCharsets.UTF_8), log);
            if (log != null) { lastLog = log; log.flush(); }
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
        HttpRequest r = carry(withEnvHeaders(logical), encKey, encIv);
        switch (c.placement) {
            case BODY_RAW -> r = r.withBody(ct == null ? "" : ct);
            case BODY_JSON_FIELD -> r = r.withBody(ct == null ? "{}" : wrapJson(ct, c.field));
            case QUERY_PARAM -> r = r.withBody("").withRemovedHeader("Content-Type").withPath(setQueryParam(r.path(), c.field, ct));
            case FORM_PARAM -> {
                String form = formWrapper != null ? formWrapper : "";
                String v = ct == null ? null : URLEncoder.encode(ct, StandardCharsets.UTF_8);
                r = r.withHeader("Content-Type", "application/x-www-form-urlencoded").withBody(setFormParam(form, c.field, v));
            }
            case PARAMS_JWE -> { } // los parámetros se cifran en sealParams()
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
        return plainResponse(body, headersLower, session, verbose ? new CryptoLog("Descifrar response") : null);
    }

    /**
     * Híbrido: SAME_KEY = la misma llave e IV del request (mismos x-key/x-iv); RESPONSE_HEADERS = x-key/x-iv de la
     * respuesta con la llave privada del cliente. Con contenido JWE se descifran todos los JWE del cuerpo.
     */
    public String plainResponse(String body, Map<String, String> headersLower, Hybrid.Session session, CryptoLog log) {
        if (!active() || body == null || body.isBlank()) return null;
        if (!hybrid()) return plainResponse(body);
        Hybrid.Config c = env.hybrid;
        if (c.responseMode == Hybrid.ResponseMode.NONE) return null;
        try {
            Hybrid.Session s = session;
            if (c.responseMode == Hybrid.ResponseMode.RESPONSE_HEADERS && headersLower != null) {
                String k = headersLower.get(c.keyName.toLowerCase(Locale.ROOT));
                String iv = headersLower.get(c.ivName.toLowerCase(Locale.ROOT));
                if (k != null && iv != null) s = Hybrid.recover(k, iv, c, c.clientPrivateKey, log);
            } else if (log != null && s != null) log.add("Respuesta con la misma llave/IV del request (SAME_KEY) · llave " + CryptoLog.fingerprint(s.key()));
            if (s == null) return null;
            if (c.content == Hybrid.ContentFormat.JWE_DIR) return openAllJwe(body, s, log);
            String ct = responseCipher(body, c);
            if (ct == null) return null;
            return Hybrid.open(ct, c, s, log);
        } catch (Exception e) {
            if (log != null) log.add("No se pudo descifrar: " + e.getMessage());
            return "[No se pudo descifrar la respuesta: " + e.getClass().getSimpleName() + (e.getMessage() == null ? "" : ": " + e.getMessage()) + "]";
        } finally {
            if (log != null) { lastLog = log; log.flush(); }
        }
    }

    /** Descifra el cuerpo JWE, o cada JWE dentro de un JSON (se reemplaza por su texto plano). */
    private String openAllJwe(String body, Hybrid.Session s, CryptoLog log) throws GeneralSecurityException {
        String t = body.trim();
        String bare = t.startsWith("\"") && t.endsWith("\"") ? t.substring(1, t.length() - 1) : t;
        if (Jwe.looksLikeJwe(bare)) return Jwe.decryptDir(bare, s.key(), s.iv(), log);
        if (!Json.looksLikeJson(t)) return null;
        Object root = Json.parse(t);
        int[] n = {0};
        Object out = replaceJwe(root, s, log, n, "");
        return n[0] == 0 ? null : Json.write(out);
    }

    private Object replaceJwe(Object o, Hybrid.Session s, CryptoLog log, int[] n, String path) throws GeneralSecurityException {
        if (o instanceof String str && Jwe.looksLikeJwe(str)) {
            if (log != null) log.add("— campo " + (path.isEmpty() ? "(raíz)" : path));
            String pt = Jwe.decryptDir(str, s.key(), s.iv(), log);
            n[0]++;
            try { return Json.looksLikeJson(pt) ? Json.parse(pt) : pt; } catch (Exception e) { return pt; }
        }
        if (o instanceof Map<?, ?> m) {
            Map<String, Object> copy = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) copy.put(String.valueOf(e.getKey()), replaceJwe(e.getValue(), s, log, n, path.isEmpty() ? String.valueOf(e.getKey()) : path + "." + e.getKey()));
            return copy;
        }
        if (o instanceof List<?> l) {
            List<Object> copy = new ArrayList<>();
            for (int i = 0; i < l.size(); i++) copy.add(replaceJwe(l.get(i), s, log, n, path + "[" + i + "]"));
            return copy;
        }
        return o;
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
        if (Hybrid.looksCipher(t, c)) return t;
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

    /** Texto cifrado del request (híbrido) según la ubicación configurada. */
    public String cipherOf(HttpRequest r) { return hybrid() ? cipherValue(r) : null; }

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
            case PARAMS_JWE -> { return null; }
        }
        return null;
    }

    // ---------- Modo parámetros JWE ----------

    /** Parámetros a cifrar: los configurados, los detectados en el request capturado o todos los del alcance. */
    List<String> paramTargets(HttpRequest r) {
        Hybrid.Config c = env.hybrid;
        if (!c.paramFields.isEmpty()) return c.paramFields;
        if (!detectedParams.isEmpty()) return detectedParams;
        return new ArrayList<>(scopeParams(r).keySet());
    }

    /** Parámetros del alcance (query, body o ambos) → valor, sin x-key/x-iv. */
    Map<String, String> scopeParams(HttpRequest r) {
        Hybrid.Config c = env.hybrid;
        Map<String, String> m = new LinkedHashMap<>();
        if (c.paramScope != Hybrid.ParamScope.BODY) {
            int q = r.path().indexOf('?');
            if (q >= 0) for (String kv : r.path().substring(q + 1).split("&")) {
                if (kv.isEmpty()) continue;
                int eq = kv.indexOf('=');
                String k = decode(eq < 0 ? kv : kv.substring(0, eq));
                if (!k.equalsIgnoreCase(c.keyName) && !k.equalsIgnoreCase(c.ivName)) m.putIfAbsent(k, eq < 0 ? "" : decode(kv.substring(eq + 1)));
            }
        }
        if (c.paramScope != Hybrid.ParamScope.QUERY) {
            String body = r.bodyToString();
            if (body != null && !body.isBlank()) {
                if (Json.looksLikeJson(body)) {
                    try { jsonLeaves(Json.parse(body), "", m); } catch (Exception ignored) { }
                } else for (String kv : body.split("&")) {
                    if (kv.isEmpty()) continue;
                    int eq = kv.indexOf('=');
                    m.putIfAbsent(decode(eq < 0 ? kv : kv.substring(0, eq)), eq < 0 ? "" : decode(kv.substring(eq + 1)));
                }
            }
        }
        return m;
    }

    private static void jsonLeaves(Object o, String path, Map<String, String> out) {
        if (o instanceof Map<?, ?> m) { for (Map.Entry<?, ?> e : m.entrySet()) jsonLeaves(e.getValue(), path.isEmpty() ? String.valueOf(e.getKey()) : path + "." + e.getKey(), out); return; }
        if (o instanceof List<?>) return;
        if (!path.isEmpty() && o != null) out.putIfAbsent(path, String.valueOf(o));
    }

    /** Parámetros del alcance cuyo valor es un JWE. */
    public Map<String, String> jweParams(HttpRequest r) {
        Map<String, String> out = new LinkedHashMap<>();
        scopeParams(r).forEach((k, v) -> { if (Jwe.looksLikeJwe(v)) out.put(k, v); });
        return out;
    }

    /** Valor de un parámetro (query, form o campo JSON con a.b) según el alcance. */
    String getParam(HttpRequest r, String name) {
        return scopeParams(r).get(name);
    }

    /** Cambia el valor de un parámetro donde esté (query, form o JSON). */
    public HttpRequest setParam(HttpRequest r, String name, String value) {
        Hybrid.Config c = env.hybrid;
        if (c.paramScope != Hybrid.ParamScope.BODY && queryParam(r.path(), name) != null) return r.withPath(setQueryParam(r.path(), name, value));
        String body = r.bodyToString();
        if (c.paramScope != Hybrid.ParamScope.QUERY && body != null && !body.isBlank()) {
            if (Json.looksLikeJson(body)) {
                try {
                    Object root = Json.parse(body);
                    if (fieldValue(root, name) != null) return r.withBody(Json.write(Json.with(root, path(name), value)));
                } catch (Exception ignored) { }
            } else if (formParam(body, name) != null)
                return r.withBody(setFormParam(body, name, URLEncoder.encode(value, StandardCharsets.UTF_8)));
        }
        return r;
    }

    private static String pathOnly(String p) {
        int q = p.indexOf('?');
        return q < 0 ? p : p.substring(0, q);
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
