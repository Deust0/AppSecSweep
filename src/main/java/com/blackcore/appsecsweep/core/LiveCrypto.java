package com.blackcore.appsecsweep.core;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.blackcore.appsecsweep.crypto.CryptoLog;
import com.blackcore.appsecsweep.crypto.Hybrid;
import com.blackcore.appsecsweep.crypto.Jwe;

import java.util.*;
import java.util.function.Supplier;

/**
 * Cifrado/descifrado del tráfico normal de Burp (Proxy, Repeater, historial), fuera de las corridas:
 * - Request: lee x-key/x-iv, descifra RSA-OAEP-256 → llave AES y luego AES-GCM (JWE dir) sobre data o los parámetros.
 * - Response: misma llave e IV del request (mismos x-key/x-iv) o x-key/x-iv de la respuesta.
 * - Las sesiones que cifra la extensión se recuerdan (x-key → llave/IV) para descifrar su respuesta sin la llave privada
 *   del gatekeeper.
 * - Cabecera {@value #ENCRYPT_HEADER}: el request lleva el texto plano y se cifra justo antes de salir
 *   (valor = nombre del perfil, o "1" para el perfil que coincida con el host).
 */
public final class LiveCrypto {

    public static final String ENCRYPT_HEADER = "X-ASW-Cifrar";

    /** Resultado de descifrar: texto plano (o null), sesión, ambiente y log del proceso. */
    public record Decrypted(Environment env, String plain, Hybrid.Session session, String log, boolean ok) {}

    private final Supplier<List<Environment>> environments;
    /** x-key → sesión (las que cifra la extensión). */
    private final Map<String, Hybrid.Session> sessions = Collections.synchronizedMap(new LinkedHashMap<>(256, 0.75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, Hybrid.Session> e) { return size() > 2000; }
    });

    public LiveCrypto(Supplier<List<Environment>> environments) { this.environments = environments; }

    /** Ambiente con cifrado que aplica al host/ruta del request. */
    public Environment envFor(HttpRequest r) {
        if (r == null || r.httpService() == null) return null;
        for (Environment e : environments.get())
            if (e.hasCrypto() && !e.hosts.isEmpty() && e.matches(r.httpService().host(), r.path())) return e;
        return null;
    }

    public Environment envByName(String name) {
        for (Environment e : environments.get()) if (e.hasCrypto() && e.name.equalsIgnoreCase(name.trim())) return e;
        return null;
    }

    /** ¿El request parece cifrado con el esquema de su ambiente? */
    public boolean applies(HttpRequest r) {
        Environment e = envFor(r);
        return e != null && new Transport(e).looksEncrypted(r);
    }

    public void remember(String encKey, Hybrid.Session s) {
        if (encKey != null && s != null) sessions.put(encKey.trim(), s);
    }

    /** Descifra el request (texto plano del cuerpo o, en modo parámetros, método + ruta + cuerpo en claro). */
    public Decrypted decryptRequest(HttpRequest r) {
        Environment env = envFor(r);
        if (env == null) return new Decrypted(null, null, null, "Ningún perfil de cifrado coincide con " + host(r), false);
        Transport tr = new Transport(env);
        Hybrid.Session known = env.hasHybrid() ? sessions.get(keyOf(r, env)) : null;
        if (known != null) {
            // La cifró la extensión: se descifra con la sesión recordada (no hace falta la llave privada del gatekeeper)
            CryptoLog log = new CryptoLog("Descifrar request " + r.method() + " " + r.pathWithoutQuery());
            log.add("Sesión conocida (cifrada por AppSec Sweep) · llave " + CryptoLog.fingerprint(known.key()));
            try {
                String plain = openWithSession(tr, env, r, known, log);
                log.flush();
                return new Decrypted(env, plain, known, log.text(), plain != null);
            } catch (Exception e) {
                log.add("No se pudo descifrar: " + e.getMessage());
                log.flush();
                return new Decrypted(env, null, known, log.text(), false);
            }
        }
        if (tr.paramsMode()) {
            HttpRequest l = tr.unwrapParams(r);
            String log = tr.lastLog() == null ? "" : tr.lastLog().text();
            return new Decrypted(env, l == null ? null : tr.plainView(tr.logicalFrom(l, null)), tr.capturedSession(), log, l != null);
        }
        String plain = tr.unwrap(r);
        String log = tr.lastLog() == null ? "" : tr.lastLog().text();
        return new Decrypted(env, plain, tr.capturedSession(), log, plain != null);
    }

    private String openWithSession(Transport tr, Environment env, HttpRequest r, Hybrid.Session s, CryptoLog log) throws Exception {
        if (tr.paramsMode()) {
            HttpRequest l = r;
            for (Map.Entry<String, String> e : tr.jweParams(r).entrySet()) {
                log.add("— " + e.getKey());
                l = tr.setParam(l, e.getKey(), Jwe.decryptDir(e.getValue(), s.key(), s.iv(), log));
            }
            return tr.plainView(tr.logicalFrom(l, null));
        }
        String ct = tr.cipherOf(r);
        return ct == null ? null : Hybrid.open(ct, env.hybrid, s, log);
    }

    /** Descifra la respuesta con la sesión del request (recordada o recuperada de x-key) o con x-key/x-iv de la respuesta. */
    public Decrypted decryptResponse(HttpRequest req, HttpResponse resp) {
        Environment env = envFor(req);
        if (env == null || resp == null) return new Decrypted(null, null, null, "Ningún perfil de cifrado coincide con " + host(req), false);
        Transport tr = new Transport(env);
        Hybrid.Session s = null;
        String origin = "";
        if (env.hasHybrid()) {
            s = sessions.get(keyOf(req, env));
            if (s != null) origin = "sesión recordada (cifrada por AppSec Sweep)";
            else {
                Decrypted d = decryptRequest(req);
                s = d.session();
                if (s != null) origin = "sesión recuperada de " + env.hybrid.keyName + " con la llave privada";
            }
        }
        Map<String, String> h = new HashMap<>();
        for (HttpHeader x : resp.headers()) h.put(x.name().toLowerCase(Locale.ROOT), x.value());
        CryptoLog log = new CryptoLog("Descifrar response de " + req.method() + " " + req.pathWithoutQuery());
        if (!origin.isEmpty()) log.add("Llave/IV: " + origin);
        else if (env.hasHybrid() && env.hybrid.responseMode == Hybrid.ResponseMode.SAME_KEY)
            log.warn("No se conoce la llave del request: cárgala privada del gatekeeper (QA) o cifra el request con AppSec Sweep");
        String plain = tr.plainResponse(resp.bodyToString(), h, s, log);
        boolean ok = plain != null && !plain.startsWith("[No se pudo");
        return new Decrypted(env, plain, s, log.text(), ok);
    }

    /**
     * Cifra un request lógico (texto plano en el cuerpo, o parámetros en claro en modo parámetros) con una sesión nueva.
     * La sesión queda recordada para descifrar la respuesta.
     */
    public Transport.Wire encrypt(HttpRequest logical, Environment env) throws Exception {
        return encrypt(logical, env, null, null, null);
    }

    /** Con sesión fija (modo CAPTURED): se reenvían esos x-key/x-iv y se cifra con su llave/IV. */
    public Transport.Wire encrypt(HttpRequest logical, Environment env, Hybrid.Session fixed, String encKey, String encIv) throws Exception {
        Transport tr = new Transport(env).verbose(true);
        if (fixed != null && encKey != null && encIv != null) tr.fix(fixed, encKey, encIv);
        Transport.Wire w = tr.seal(logical.withRemovedHeader(ENCRYPT_HEADER));
        if (env.hasHybrid() && w.session() != null) remember(keyOf(w.request(), env), w.session());
        return w;
    }

    /** Desde el editor: el usuario cambió el texto plano → request recifrado (llave e IV nuevos). */
    public HttpRequest reencrypt(HttpRequest original, String editedPlain) throws Exception {
        Environment env = envFor(original);
        if (env == null) throw new IllegalStateException("Ningún perfil de cifrado coincide con " + host(original));
        Transport tr = new Transport(env);
        // Modo CAPTURED: se conservan los x-key/x-iv del request y su llave (recordada o recuperada con la privada)
        Hybrid.Session keep = null;
        String ek = null, ei = null;
        if (tr.capturedKeys()) {
            ek = tr.keyOf(original);
            ei = tr.ivOf(original);
            keep = ek == null ? null : sessions.get(ek.trim());
            if (keep == null && ek != null) keep = decryptRequest(original).session();
        }
        HttpRequest logical;
        if (tr.paramsMode()) {
            // Vista "MÉTODO ruta\n\ncuerpo"
            String text = editedPlain.replace("\r", "");
            int nl = text.indexOf('\n');
            String first = (nl < 0 ? text : text.substring(0, nl)).trim();
            String body = nl < 0 ? "" : text.substring(nl + 1).replaceFirst("^\\n", "");
            int sp = first.indexOf(' ');
            HttpRequest r = original;
            if (sp > 0) r = r.withMethod(first.substring(0, sp)).withPath(first.substring(sp + 1).trim());
            logical = tr.logicalFrom(r.withBody(body), null);
        } else {
            tr.cipherOf(original); // conserva envoltorios JSON/form del cable
            logical = tr.logicalFrom(original, editedPlain);
        }
        return encrypt(logical, env, keep, ek, ei).request();
    }

    /** HttpHandler: si el request trae {@value #ENCRYPT_HEADER}, se cifra antes de salir. null = no aplica. */
    public HttpRequest encryptIfMarked(HttpRequest r) throws Exception {
        String mark = r.headerValue(ENCRYPT_HEADER);
        if (mark == null) return null;
        Environment env = mark.isBlank() || mark.trim().equals("1") || mark.trim().equalsIgnoreCase("true") ? envFor(r) : envByName(mark);
        if (env == null) throw new IllegalStateException("No hay perfil de cifrado para " + ENCRYPT_HEADER + ": " + mark);
        HttpRequest clean = r.withRemovedHeader(ENCRYPT_HEADER);
        // Modo CAPTURED: si el request ya trae x-key/x-iv de una sesión conocida, se reutilizan
        if (env.hasHybrid() && env.hybrid.sessionMode == Hybrid.SessionMode.CAPTURED) {
            Transport t = new Transport(env);
            String ek = t.keyOf(clean), ei = t.ivOf(clean);
            Hybrid.Session s = ek == null ? null : sessions.get(ek.trim());
            if (s == null && ek != null && ei != null && env.hybrid.capturePrivateKey != null) {
                try { s = Hybrid.recover(ek, ei, env.hybrid, env.hybrid.capturePrivateKey); } catch (Exception ignored) { }
            }
            if (s != null) return encrypt(clean, env, s, ek, ei).request();
        }
        return encrypt(clean, env).request();
    }

    private static String keyOf(HttpRequest r, Environment env) {
        if (!env.hasHybrid()) return "";
        Hybrid.Config c = env.hybrid;
        String v = c.carrier == Hybrid.Carrier.HEADER ? r.headerValue(c.keyName) : Transport.queryParam(r.path(), c.keyName);
        return v == null ? "" : v.trim();
    }

    private static String host(HttpRequest r) {
        return r == null || r.httpService() == null ? "(sin host)" : r.httpService().host();
    }
}
