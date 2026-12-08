package com.blackcore.appsecsweep.core;

import com.blackcore.appsecsweep.util.Json;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Pattern;

/** Configuración de una corrida: modo, módulos, contrato, ambientes, diccionario y sesión B. */
public final class Profile {

    /** Tipo de objetivo. AUTO lo decide con la línea base. */
    public enum Mode {
        AUTO("Automático"), APIM("Vía APIM"), MICRO("Micro directo / dominio"), WEB("Aplicación web");
        public final String label;
        Mode(String l) { label = l; }
        @Override public String toString() { return label; }
    }

    // Módulos
    public static final String M_CHARS = "CHARS";
    public static final String M_HEADERS = "HEADERS";
    public static final String M_COOKIES = "COOKIES";
    public static final String M_JSON_TYPES = "JSON_TYPES";
    public static final String M_MASS = "MASS_ASSIGNMENT";
    public static final String M_STRUCT = "JSON_STRUCTURE";
    public static final String M_METHOD = "METHOD";
    public static final String M_AUTHZ = "AUTHZ";
    public static final String M_PATH_ID = "PATH_ID";
    public static final String M_ENCODED_ID = "ENCODED_ID";
    public static final String M_HPP = "PARAM_POLLUTION";
    public static final String M_INJECTION = "INJECTION";
    public static final String M_TRAVERSAL = "PATH_TRAVERSAL";
    public static final String M_BOUNDARY = "BOUNDARY";
    public static final String M_SMUGGLING = "SMUGGLING";
    public static final String M_RATELIMIT = "RATE_LIMIT";
    public static final String M_WEB = "WEB_SECURITY";
    public static final String M_JWE = "JWE_GATEKEEPER";
    public static final String M_DISCOVERY = "DISCOVERY";
    public static final String M_TECH = "TECH";
    public static final String M_BASELINE = "BASELINE";
    public static final String M_FLOW = "FLOW";

    /** Módulo -> {nombre corto para tablas, descripción}. */
    public static final LinkedHashMap<String, String[]> MODULES = new LinkedHashMap<>();
    static {
        MODULES.put(M_CHARS, new String[]{"Caracteres", "Caracteres especiales uno a uno por parámetro (JSON, query, form)"});
        MODULES.put(M_HEADERS, new String[]{"Cabeceras", "Cabeceras x-* / Authorization: eliminar, vaciar, alterar, duplicar, cruce de canal"});
        MODULES.put(M_COOKIES, new String[]{"Cookies", "Cookies: eliminar o alterar la sesión (web)"});
        MODULES.put(M_JSON_TYPES, new String[]{"Tipos", "Confusión de tipos en JSON"});
        MODULES.put(M_BOUNDARY, new String[]{"Valores límite", "Números (negativos, cero, desbordes), fechas inválidas, correos, literales; montos negativos"});
        MODULES.put(M_INJECTION, new String[]{"Inyecciones", "SSTI, SQL, NoSQL, comandos, LDAP, XPath, CRLF, formato, redirección abierta, SSRF local, XXE interno, prototype pollution (con indicadores, sin sleep ni callbacks)"});
        MODULES.put(M_TRAVERSAL, new String[]{"Path traversal", "Traversal/LFI en parámetros, JSON, ruta y marcadores; codificaciones y bypass de normalización (..;/, %2e, doble codificación)"});
        MODULES.put(M_MASS, new String[]{"Asig. masiva", "Asignación masiva: campos/parámetros extra en JSON, query y form"});
        MODULES.put(M_HPP, new String[]{"Param. pollution", "Parámetros duplicados en query, form y JSON (GET y POST)"});
        MODULES.put(M_STRUCT, new String[]{"Estructura", "JSON malformado, claves duplicadas, profundidad, Content-Type"});
        MODULES.put(M_METHOD, new String[]{"Métodos", "Métodos HTTP no esperados"});
        MODULES.put(M_AUTHZ, new String[]{"Autorización", "Autorización con sesión B (BOLA/BFLA)"});
        MODULES.put(M_PATH_ID, new String[]{"IDs ruta", "IDs numéricos/UUID en la ruta (IDOR)"});
        MODULES.put(M_ENCODED_ID, new String[]{"IDs codificados", "IDs en Base64/Base64URL/hex/GID: decodificar, alterar y recodificar"});
        MODULES.put(M_WEB, new String[]{"Seguridad web", "Cabeceras de seguridad, flags de cookies, CORS, divulgación de versión"});
        MODULES.put(M_JWE, new String[]{"Gatekeeper", "Gatekeeper JWE o híbrido (x-key/x-iv): sin cifrar, llave/IV ausentes o alterados, cifrado manipulado, llave o padding incorrectos, replay"});
        MODULES.put(M_SMUGGLING, new String[]{"Smuggling", "HTTP Request Smuggling por tiempos (CL.TE / TE.CL con variantes de Transfer-Encoding). No disruptivo: secuencial y sin prefijos envenenados"});
        MODULES.put(M_FLOW, new String[]{"Flujos", "1 a 3 flujos por endpoint según el request (replay/integridad del cifrado, IDOR, autenticación, reglas de negocio, confirmación de inyección SQL); secuenciales y no disruptivos"});
        MODULES.put(M_RATELIMIT, new String[]{"Rate limit", "Ráfaga acotada y controlada para verificar throttling (429/Retry-After/cabeceras RateLimit) y evasión por cabeceras de IP"});
        MODULES.put(M_DISCOVERY, new String[]{"Directorios", "Directorios y archivos según la tecnología detectada (Spring, Tomcat, PHP, Laravel, Nginx...)"});
    }

    public static String shortName(String module) {
        if (M_BASELINE.equals(module)) return "Línea base";
        if (M_TECH.equals(module)) return "Tecnología";
        String[] v = MODULES.get(module);
        return v == null ? module : v[0];
    }

    public Mode mode = Mode.AUTO;
    public final Set<String> modules = new LinkedHashSet<>(List.of(M_CHARS, M_HEADERS, M_COOKIES, M_JSON_TYPES,
            M_MASS, M_HPP, M_STRUCT, M_METHOD, M_ENCODED_ID, M_WEB, M_JWE, M_INJECTION, M_TRAVERSAL, M_BOUNDARY, M_FLOW));
    /** Flujos automáticos por endpoint (1-3). */
    public int maxFlows = 3;
    public int threads = 3;
    public int delayMs = 150;
    public int maxTests = 6000;
    /** Tarjeta de seguridad / HU a la que se asignan los resultados de la corrida. */
    public String group = "Sin asignar";

    // Rate limit (controlado)
    public int rlRequests = 30;          // máximo 200
    public int rlConcurrency = 2;        // máximo 5
    public int rlDelayMs = 0;
    public boolean rlAllowNonIdempotent = false;
    public boolean rlTestBypass = true;

    // Smuggling
    public int smugglingTimeoutMs = 7000;

    // Payloads adicionales
    public final List<String[]> extraChars = new ArrayList<>();
    public final List<com.blackcore.appsecsweep.modules.Payloads.Injection> extraInjections = new ArrayList<>();
    public boolean rejectUnknownFields = false;
    public boolean onlyInScope = true;

    public final Map<String, Pattern> fieldRegex = new LinkedHashMap<>();
    public final Map<String, Pattern> headerRegex = new LinkedHashMap<>();
    public final Set<String> requiredHeaders = new LinkedHashSet<>(List.of(
            "authorization", "x-api-key", "x-guid", "x-session", "x-channel", "x-medium", "x-device-ip", "x-app"));
    public final Set<String> apimOnlyHeaders = new LinkedHashSet<>(List.of("x-api-key", "ocp-apim-subscription-key"));
    public final List<String> channels = new ArrayList<>(List.of("APP", "WEB", "ATM", "POS"));
    public final List<String> extraFields = new ArrayList<>(List.of("isAdmin", "role", "accountId", "customerId", "status", "userId"));
    public final Pattern sessionCookie = Pattern.compile("(?i).*(sess|token|auth|jwt|sid|login|remember).*");
    public final Map<String, String> sessionB = new LinkedHashMap<>();
    public final Map<String, String> dictionary = new LinkedHashMap<>();

    // Ambientes / gatekeepers
    public final List<Environment> environments = new ArrayList<>();
    /** null = automático por host; NO_ENV = ninguno; otro = forzado. */
    public Environment forcedEnvironment;
    /** x-key/x-iv en esta corrida: null = según el perfil de cifrado; RANDOM o CAPTURED lo fuerzan. */
    public com.blackcore.appsecsweep.crypto.Hybrid.SessionMode sessionOverride;
    public static final Environment NO_ENV = new Environment();
    static { NO_ENV.name = "Ninguno (sin cifrado)"; }

    // Descubrimiento
    public final Map<String, List<String>> extraWordlists = new LinkedHashMap<>();
    public int discoveryPrefixDepth = 2;

    public Profile() {
        dictionary.put(M_CHARS, "Validación de caracteres especiales en parámetros");
        dictionary.put(M_HEADERS, "Validación de cabeceras obligatorias");
        dictionary.put(M_COOKIES, "Gestión de sesión (cookies)");
        dictionary.put(M_JSON_TYPES, "Validación de tipos de datos");
        dictionary.put(M_MASS, "Asignación masiva de parámetros");
        dictionary.put(M_HPP, "Contaminación de parámetros (HPP)");
        dictionary.put(M_INJECTION, "Validación de entradas contra inyección");
        dictionary.put(M_TRAVERSAL, "Validación de rutas y archivos (path traversal)");
        dictionary.put(M_BOUNDARY, "Validación de valores límite y reglas de negocio");
        dictionary.put(M_SMUGGLING, "Consistencia de parseo HTTP (request smuggling)");
        dictionary.put(M_RATELIMIT, "Control de tasa de solicitudes (throttling)");
        dictionary.put(M_STRUCT, "Validación de estructura del mensaje");
        dictionary.put(M_METHOD, "Métodos HTTP permitidos");
        dictionary.put(M_AUTHZ, "Control de acceso horizontal/vertical");
        dictionary.put(M_PATH_ID, "Referencia directa insegura a objetos");
        dictionary.put(M_ENCODED_ID, "Referencia directa insegura a objetos (ID codificado)");
        dictionary.put(M_WEB, "Configuración segura de cabeceras y cookies");
        dictionary.put(M_JWE, "Cifrado de mensajes (gatekeeper JWE)");
        dictionary.put(M_DISCOVERY, "Exposición de recursos y archivos sensibles");
        dictionary.put(M_TECH, "Identificación de tecnología");
        dictionary.put(M_BASELINE, "Línea base");
    }

    public String validationFor(String module) { return dictionary.getOrDefault(module, module); }

    public Pattern regexForField(List<Object> path) {
        Pattern p = fieldRegex.get(Json.pathToString(path));
        return p != null ? p : fieldRegex.get(Json.leafName(path));
    }

    public Pattern regexForName(String name) { return fieldRegex.get(name); }

    /** Ambiente que aplica a un host/ruta según la configuración. */
    public Environment environmentFor(String host, String path) {
        if (forcedEnvironment == NO_ENV) return null;
        if (forcedEnvironment != null) return forcedEnvironment;
        for (Environment e : environments) if (!e.hosts.isEmpty() && e.matches(host, path)) return e;
        return null;
    }

    @SuppressWarnings("unchecked")
    public void loadFile(Path file) throws Exception {
        Object root = resolveSecrets(Json.parse(Files.readString(file, StandardCharsets.UTF_8)), file.getParent());
        if (!(root instanceof Map<?, ?> m0)) throw new IllegalArgumentException("El perfil debe ser un objeto JSON");
        Map<String, Object> m = (Map<String, Object>) m0;

        if (m.get("modo") instanceof String s) mode = Mode.valueOf(s.trim().toUpperCase(Locale.ROOT));
        if (m.get("hilos") instanceof Json.Num n) threads = Integer.parseInt(n.raw());
        if (m.get("retardoMs") instanceof Json.Num n) delayMs = Integer.parseInt(n.raw());
        if (m.get("maxPruebas") instanceof Json.Num n) maxTests = Integer.parseInt(n.raw());
        if (m.get("rechazarCamposExtra") instanceof Boolean b) rejectUnknownFields = b;
        if (m.get("soloEnScope") instanceof Boolean b) onlyInScope = b;

        if (m.get("modulos") instanceof List<?> l) {
            modules.clear();
            for (Object o : l) modules.add(o.toString().toUpperCase(Locale.ROOT));
        }
        if (m.get("contrato") instanceof Map<?, ?> c) {
            Map<String, Object> contrato = (Map<String, Object>) c;
            if (contrato.get("campos") instanceof Map<?, ?> f)
                ((Map<String, Object>) f).forEach((k, v) -> fieldRegex.put(k, Pattern.compile(String.valueOf(v))));
            if (contrato.get("cabeceras") instanceof Map<?, ?> h)
                ((Map<String, Object>) h).forEach((k, v) -> headerRegex.put(k.toLowerCase(Locale.ROOT), Pattern.compile(String.valueOf(v))));
        }
        replaceLower(m.get("cabecerasObligatorias"), requiredHeaders);
        replaceLower(m.get("cabecerasSoloApim"), apimOnlyHeaders);
        if (m.get("canales") instanceof List<?> l) { channels.clear(); for (Object o : l) channels.add(o.toString()); }
        if (m.get("camposExtra") instanceof List<?> l) { extraFields.clear(); for (Object o : l) extraFields.add(o.toString()); }
        if (m.get("sesionB") instanceof Map<?, ?> s)
            ((Map<String, Object>) s).forEach((k, v) -> sessionB.put(k, String.valueOf(v)));
        if (m.get("diccionario") instanceof Map<?, ?> d)
            ((Map<String, Object>) d).forEach((k, v) -> dictionary.put(k.toUpperCase(Locale.ROOT), String.valueOf(v)));
        if (m.get("ambientes") instanceof List<?> l)
            for (Object o : l) if (o instanceof Map<?, ?> em) environments.add(Environment.fromMap((Map<String, Object>) em));
        if (m.get("tarjeta") instanceof String g && !g.isBlank()) group = g.trim();
        if (m.get("rateLimit") instanceof Map<?, ?> r0) {
            Map<String, Object> r = (Map<String, Object>) r0;
            if (r.get("solicitudes") instanceof Json.Num n) rlRequests = clamp(Integer.parseInt(n.raw()), 5, 200);
            if (r.get("concurrencia") instanceof Json.Num n) rlConcurrency = clamp(Integer.parseInt(n.raw()), 1, 5);
            if (r.get("retardoMs") instanceof Json.Num n) rlDelayMs = clamp(Integer.parseInt(n.raw()), 0, 5000);
            if (r.get("permitirNoIdempotentes") instanceof Boolean b) rlAllowNonIdempotent = b;
            if (r.get("probarEvasion") instanceof Boolean b) rlTestBypass = b;
        }
        if (m.get("smuggling") instanceof Map<?, ?> s0 && ((Map<String, Object>) s0).get("timeoutMs") instanceof Json.Num n)
            smugglingTimeoutMs = clamp(Integer.parseInt(n.raw()), 3000, 20000);
        if (m.get("payloadsExtra") instanceof Map<?, ?> px0) {
            Map<String, Object> px = (Map<String, Object>) px0;
            if (px.get("caracteres") instanceof List<?> l) for (Object o : l) extraChars.add(new String[]{String.valueOf(o), String.valueOf(o)});
            if (px.get("inyecciones") instanceof List<?> l) for (Object o : l) {
                if (!(o instanceof Map<?, ?> im)) continue;
                List<String> ind = new ArrayList<>();
                if (im.get("indicadores") instanceof List<?> il) for (Object x : il) ind.add(String.valueOf(x).toLowerCase(Locale.ROOT));
                extraInjections.add(new com.blackcore.appsecsweep.modules.Payloads.Injection(
                        String.valueOf(im.get("categoria") == null ? "Personalizado" : im.get("categoria")),
                        String.valueOf(im.get("payload")), ind, com.blackcore.appsecsweep.modules.Payloads.Ctx.ANY));
            }
            if (px.get("archivo") instanceof String f && !f.isBlank()) {
                Path pf = file.getParent() == null ? Path.of(f) : file.getParent().resolve(f);
                for (String line : Files.readAllLines(pf, StandardCharsets.UTF_8)) {
                    if (line.isBlank() || line.startsWith("#")) continue;
                    extraInjections.add(new com.blackcore.appsecsweep.modules.Payloads.Injection("Personalizado", line, List.of(),
                            com.blackcore.appsecsweep.modules.Payloads.Ctx.ANY));
                }
            }
        }
        if (m.get("descubrimiento") instanceof Map<?, ?> d0) {
            Map<String, Object> d = (Map<String, Object>) d0;
            if (d.get("profundidadRuta") instanceof Json.Num n) discoveryPrefixDepth = Integer.parseInt(n.raw());
            if (d.get("listas") instanceof Map<?, ?> wl)
                ((Map<String, Object>) wl).forEach((k, v) -> {
                    List<String> list = new ArrayList<>();
                    if (v instanceof List<?> vl) for (Object o : vl) list.add(String.valueOf(o));
                    extraWordlists.put(k.toLowerCase(Locale.ROOT), list);
                });
        }
    }

    static int clamp(int v, int min, int max) { return Math.max(min, Math.min(max, v)); }

    /**
     * Resuelve referencias a secretos para no dejarlos escritos en el perfil:
     * "${env:NOMBRE}" → variable de entorno; "${file:ruta}" → contenido de un archivo (relativo al perfil).
     */
    @SuppressWarnings("unchecked")
    static Object resolveSecrets(Object o, Path base) throws Exception {
        if (o instanceof String s) {
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\$\\{(env|file):([^}]+)}").matcher(s);
            StringBuilder b = new StringBuilder();
            while (m.find()) {
                String v;
                if (m.group(1).equals("env")) {
                    v = System.getenv(m.group(2).trim());
                    if (v == null) throw new IllegalArgumentException("Variable de entorno no definida: " + m.group(2).trim());
                } else {
                    Path f = base == null ? Path.of(m.group(2).trim()) : base.resolve(m.group(2).trim());
                    v = Files.readString(f, StandardCharsets.UTF_8).trim();
                }
                m.appendReplacement(b, java.util.regex.Matcher.quoteReplacement(v));
            }
            m.appendTail(b);
            return b.toString();
        }
        if (o instanceof Map<?, ?> mp) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<String, Object> e : ((Map<String, Object>) mp).entrySet()) out.put(e.getKey(), resolveSecrets(e.getValue(), base));
            return out;
        }
        if (o instanceof List<?> l) {
            List<Object> out = new ArrayList<>();
            for (Object x : l) out.add(resolveSecrets(x, base));
            return out;
        }
        return o;
    }

    private static void replaceLower(Object o, Set<String> target) {
        if (o instanceof List<?> l) {
            target.clear();
            for (Object x : l) target.add(x.toString().toLowerCase(Locale.ROOT));
        }
    }

    public void parseSessionB(String text) {
        sessionB.clear();
        if (text == null) return;
        for (String line : text.split("\\R")) {
            int idx = line.indexOf(':');
            if (idx > 0) sessionB.put(line.substring(0, idx).trim(), line.substring(idx + 1).trim());
        }
    }
}
