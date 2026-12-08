package com.blackcore.appsecsweep.core;

import com.blackcore.appsecsweep.crypto.Hybrid;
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

    /** Cifrado híbrido x-key / x-iv (null = no aplica). */
    public Hybrid.Config hybrid;
    /** Datos crudos tal como se configuraron (para guardar/editar en la pestaña Cifrado; sin contenido de llaves). */
    public Map<String, Object> source = new LinkedHashMap<>();

    public boolean hasJwe() { return jwe != null; }
    public boolean hasHybrid() { return hybrid != null; }
    /** Hay algún cifrado de mensajes configurado. */
    public boolean hasCrypto() { return jwe != null || hybrid != null; }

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
    public static Environment fromMap(Map<String, Object> original) throws Exception {
        Environment e = new Environment();
        e.source = original;
        // ${env:VAR} / ${file:ruta} también en los perfiles de la pestaña Cifrado
        Map<String, Object> m = (Map<String, Object>) Profile.resolveSecrets(original, null);
        if (m.get("nombre") != null) e.name = String.valueOf(m.get("nombre"));
        if (m.get("hosts") instanceof List<?> l) for (Object o : l) e.hosts.add(String.valueOf(o));
        if (m.get("rutas") instanceof List<?> l) for (Object o : l) e.pathPrefixes.add(String.valueOf(o));
        if (m.get("cabeceras") instanceof Map<?, ?> h)
            ((Map<String, Object>) h).forEach((k, v) -> e.headers.put(k, String.valueOf(v)));

        if (m.get("jwe") instanceof Map<?, ?> j0) {
            Map<String, Object> j = (Map<String, Object>) j0;
            Jwe.Params p = new Jwe.Params();
            if (j.get("alg") != null) p.alg = String.valueOf(j.get("alg"));
            if (!Jwe.RSA_OAEP_256.equals(p.alg) && !"dir".equals(p.alg))
                throw new IllegalArgumentException("Ambiente '" + e.name + "': alg " + p.alg + " no soportado; solo RSA-OAEP-256 o dir");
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
                p.sharedSecret = com.blackcore.appsecsweep.crypto.B64.dec(String.valueOf(j.get("secretoCompartidoBase64")));
            e.jwe = p;
            if (j.get("formato") != null) e.format = JweFormat.valueOf(String.valueOf(j.get("formato")).toUpperCase(Locale.ROOT));
            if (j.get("campo") != null) e.jsonField = String.valueOf(j.get("campo"));
            if (j.get("cifrarRequest") instanceof Boolean b) e.encryptRequest = b;
            if (j.get("descifrarResponse") instanceof Boolean b) e.decryptResponse = b;
            if (j.get("llavePublicaIncorrecta") != null) e.wrongPublicKey = String.valueOf(j.get("llavePublicaIncorrecta"));
        }
        if (m.get("hibrido") instanceof Map<?, ?> h0) e.hybrid = hybridFrom((Map<String, Object>) h0, e.name);
        return e;
    }

    /** Lee la sección "hibrido" del perfil o de la pestaña Cifrado. */
    public static Hybrid.Config hybridFrom(Map<String, Object> h, String envName) throws Exception {
        Hybrid.Config c = new Hybrid.Config();
        if (h.get("envolturaLlave") != null && !String.valueOf(h.get("envolturaLlave")).isBlank()
                && !Jwe.RSA_OAEP_256.equals(String.valueOf(h.get("envolturaLlave"))))
            throw new IllegalArgumentException("Ambiente '" + envName + "': envolturaLlave " + h.get("envolturaLlave")
                    + " no soportada; solo RSA-OAEP-256 (RSA/ECB/OAEPWithSHA-256AndMGF1Padding)");
        if (h.get("algoritmo") != null) c.cipher = String.valueOf(h.get("algoritmo"));
        if (h.get("bitsLlave") != null) c.keyBits = Integer.parseInt(String.valueOf(h.get("bitsLlave")));
        if (h.get("bytesIv") != null) c.ivBytes = Integer.parseInt(String.valueOf(h.get("bytesIv")));
        if (h.get("bitsTagGcm") != null) c.gcmTagBits = Integer.parseInt(String.valueOf(h.get("bitsTagGcm")));
        if (h.get("codificacion") != null) c.encoding = Hybrid.Encoding.valueOf(String.valueOf(h.get("codificacion")).toUpperCase(Locale.ROOT));
        if (h.get("cifrarIv") instanceof Boolean b) c.encryptIv = b;
        if (h.get("nombreLlave") != null) c.keyName = String.valueOf(h.get("nombreLlave"));
        if (h.get("nombreIv") != null) c.ivName = String.valueOf(h.get("nombreIv"));
        if (h.get("ubicacionLlaveIv") != null) c.carrier = Hybrid.Carrier.valueOf(String.valueOf(h.get("ubicacionLlaveIv")).toUpperCase(Locale.ROOT));
        if (h.get("ubicacionCifrado") != null) c.placement = Hybrid.Placement.valueOf(String.valueOf(h.get("ubicacionCifrado")).toUpperCase(Locale.ROOT));
        if (h.get("campo") != null) c.field = String.valueOf(h.get("campo"));
        if (h.get("respuesta") != null) c.responseMode = Hybrid.ResponseMode.valueOf(String.valueOf(h.get("respuesta")).toUpperCase(Locale.ROOT));
        if (h.get("campoRespuesta") != null) c.responseField = String.valueOf(h.get("campoRespuesta"));
        if (h.get("contenido") != null) c.content = Hybrid.ContentFormat.valueOf(String.valueOf(h.get("contenido")).toUpperCase(Locale.ROOT));
        if (h.get("formatoLlave") != null) c.keyFormat = Hybrid.KeyFormat.valueOf(String.valueOf(h.get("formatoLlave")).toUpperCase(Locale.ROOT));
        if (h.get("alcanceParametros") != null) c.paramScope = Hybrid.ParamScope.valueOf(String.valueOf(h.get("alcanceParametros")).toUpperCase(Locale.ROOT));
        if (h.get("camposParametros") instanceof List<?> l) for (Object o : l) if (!String.valueOf(o).isBlank()) c.paramFields.add(String.valueOf(o).trim());
        else if (h.get("camposParametros") instanceof String cs) for (String f : cs.split(",")) if (!f.isBlank()) c.paramFields.add(f.trim());
        if (h.get("sesion") != null) {
            String v = String.valueOf(h.get("sesion")).trim().toUpperCase(Locale.ROOT);
            c.sessionMode = v.startsWith("CAPT") || v.equals("LINEA_BASE") || v.equals("FIJA") ? Hybrid.SessionMode.CAPTURED : Hybrid.SessionMode.RANDOM;
        }
        c.normalize();
        try {
            if (h.get("llavePublicaServidor") != null && !String.valueOf(h.get("llavePublicaServidor")).isBlank())
                c.serverPublicKey = Pem.publicKey(String.valueOf(h.get("llavePublicaServidor")));
            if (h.get("llavePrivadaCliente") != null && !String.valueOf(h.get("llavePrivadaCliente")).isBlank())
                c.clientPrivateKey = Pem.privateKey(String.valueOf(h.get("llavePrivadaCliente")));
            if (h.get("llavePrivadaServidor") != null && !String.valueOf(h.get("llavePrivadaServidor")).isBlank())
                c.capturePrivateKey = Pem.privateKey(String.valueOf(h.get("llavePrivadaServidor")));
        } catch (Exception ex) {
            throw new IllegalArgumentException("Ambiente '" + envName + "': " + ex.getMessage(), ex);
        }
        return c;
    }

    public String schemeLabel() {
        if (hasHybrid()) return "Híbrido " + hybrid.summary();
        if (hasJwe()) return "JWE " + jwe.alg + "/" + jwe.enc;
        return "sin cifrado";
    }

    @Override public String toString() {
        return name + (hasHybrid() ? " (híbrido " + hybrid.keyName + "/" + hybrid.ivName + ")" : hasJwe() ? " (JWE " + jwe.alg + "/" + jwe.enc + ")" : "");
    }
}
