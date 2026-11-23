package com.blackcore.appsecsweep.core;

import com.blackcore.appsecsweep.crypto.Jwe;
import com.blackcore.appsecsweep.crypto.Pem;

import java.util.*;

/**
 * Ambiente de pruebas (QA, DEV, gatekeeper interno, URL pública de testing, APIM...).
 * Se elige automáticamente por host/ruta o a mano en el diálogo.
 */
public final class Environment {

    public enum JweFormat { RAW, JSON }

    public String name = "Sin nombre";
    public final List<String> hosts = new ArrayList<>();
    public final List<String> pathPrefixes = new ArrayList<>();
    /** Cabeceras que se agregan a todos los requests de este ambiente (ej. x-api-key de QA). */
    public final Map<String, String> headers = new LinkedHashMap<>();

    // Gatekeeper JWE (null = sin cifrado)
    public Jwe.Params jwe;
    public JweFormat format = JweFormat.RAW;
    public String jsonField = "data";
    public boolean encryptRequest = true;
    public boolean decryptResponse = true;
    /** Llave pública alternativa que NO es la del gatekeeper, para la prueba "cifrado con llave equivocada". */
    public String wrongPublicKey;

    public boolean hasJwe() { return jwe != null; }

    public boolean matches(String host, String path) {
        boolean hostOk = hosts.isEmpty();
        for (String h : hosts) if (wildcard(h, host)) { hostOk = true; break; }
        if (!hostOk) return false;
        if (pathPrefixes.isEmpty()) return true;
        for (String p : pathPrefixes) if (path.startsWith(p)) return true;
        return false;
    }

    static boolean wildcard(String pattern, String value) {
        String rx = ("\\Q" + pattern.toLowerCase(Locale.ROOT) + "\\E").replace("*", "\\E.*\\Q");
        return value.toLowerCase(Locale.ROOT).matches(rx);
    }

    @SuppressWarnings("unchecked")
    static Environment fromMap(Map<String, Object> m) throws Exception {
        Environment e = new Environment();
        if (m.get("nombre") != null) e.name = String.valueOf(m.get("nombre"));
        if (m.get("hosts") instanceof List<?> l) for (Object o : l) e.hosts.add(String.valueOf(o));
        if (m.get("rutas") instanceof List<?> l) for (Object o : l) e.pathPrefixes.add(String.valueOf(o));
        if (m.get("cabeceras") instanceof Map<?, ?> h)
            ((Map<String, Object>) h).forEach((k, v) -> e.headers.put(k, String.valueOf(v)));

        if (m.get("jwe") instanceof Map<?, ?> j0) {
            Map<String, Object> j = (Map<String, Object>) j0;
            Jwe.Params p = new Jwe.Params();
            if (j.get("alg") != null) p.alg = String.valueOf(j.get("alg"));
            if (j.get("enc") != null) p.enc = String.valueOf(j.get("enc"));
            if (j.get("kid") != null) p.kid = String.valueOf(j.get("kid"));
            if (j.get("cty") != null) p.cty = String.valueOf(j.get("cty"));
            if (j.get("cabeceraExtra") instanceof Map<?, ?> x) p.extraHeader.putAll((Map<String, Object>) x);
            try {
                if (j.get("llavePublica") != null) p.publicKey = Pem.publicKey(String.valueOf(j.get("llavePublica")));
                if (j.get("llavePrivada") != null) p.privateKey = Pem.privateKey(String.valueOf(j.get("llavePrivada")));
            } catch (Exception ex) {
                throw new IllegalArgumentException("Ambiente '" + e.name + "': " + ex.getMessage(), ex);
            }
            if (j.get("secretoCompartidoBase64") != null)
                p.sharedSecret = Base64.getDecoder().decode(String.valueOf(j.get("secretoCompartidoBase64")));
            e.jwe = p;
            if (j.get("formato") != null) e.format = JweFormat.valueOf(String.valueOf(j.get("formato")).toUpperCase(Locale.ROOT));
            if (j.get("campo") != null) e.jsonField = String.valueOf(j.get("campo"));
            if (j.get("cifrarRequest") instanceof Boolean b) e.encryptRequest = b;
            if (j.get("descifrarResponse") instanceof Boolean b) e.decryptResponse = b;
            if (j.get("llavePublicaIncorrecta") != null) e.wrongPublicKey = String.valueOf(j.get("llavePublicaIncorrecta"));
        }
        return e;
    }

    @Override public String toString() {
        return name + (hasJwe() ? " (JWE " + jwe.alg + "/" + jwe.enc + ")" : "");
    }
}
