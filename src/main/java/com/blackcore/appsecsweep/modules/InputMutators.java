package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Contract;
import com.blackcore.appsecsweep.core.TestCase.Expect;
import com.blackcore.appsecsweep.util.Json;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/** Validación de entrada: caracteres uno a uno, tipos JSON, asignación masiva y estructura. */
public final class InputMutators {
    private InputMutators() {}

    /** Diccionario de caracteres (Payloads.CHARS) + los agregados en el perfil. */
    public static List<String[]> chars(Profile p) {
        List<String[]> l = new ArrayList<>(Arrays.asList(Payloads.CHARS));
        l.addAll(p.extraChars);
        return l;
    }

    static final String[] WEB_PROBES = Payloads.REFLECTION;
    static final String LONG_VALUE = Payloads.LONG_VALUE;

    public static void generate(Context c, List<TestCase> out) {
        if (c.markers != null && !c.markers.isEmpty()) {
            // Con marcadores, el fuzzing de valores se hace solo en los puntos marcados
            c.markers.generate(c, out);
        } else {
            if (c.on(Profile.M_CHARS)) {
                if (c.json != null) jsonChars(c, out);
                paramChars(c, out);
            }
            if (c.on(Profile.M_JSON_TYPES) && c.json != null) jsonTypes(c, out);
        }
        if (c.on(Profile.M_MASS) && c.json instanceof Map) massAssignment(c, out);
        if (c.on(Profile.M_STRUCT)) structure(c, out);
    }

    // ---------- Caracteres ----------

    private static void jsonChars(Context c, List<TestCase> out) {
        List<List<Object>> leaves = new ArrayList<>();
        Json.leafPaths(c.json, new ArrayList<>(), leaves);
        for (List<Object> path : leaves) {
            Object orig = Json.get(c.json, path);
            String o = orig == null ? "" : orig.toString();
            String name = Json.pathToString(path);
            Pattern rx = c.profile.regexForField(path);
            for (String[] ch : chars(c.profile)) {
                String v = o + ch[0];
                out.add(contract(Profile.M_CHARS, "JSON", name, o + ch[1], c.base.withBody(Json.write(Json.with(c.json, path, v))), rx, v));
            }
            out.add(contract(Profile.M_CHARS, "JSON", name, "(vacío)", c.base.withBody(Json.write(Json.with(c.json, path, ""))), rx, ""));
            out.add(contract(Profile.M_CHARS, "JSON", name, "A x 5000", c.base.withBody(Json.write(Json.with(c.json, path, LONG_VALUE))), rx, LONG_VALUE));
        }
    }

    private static void paramChars(Context c, List<TestCase> out) {
        for (ParsedHttpParameter prm : c.base.parameters()) {
            HttpParameterType type = prm.type();
            if (type != HttpParameterType.URL && type != HttpParameterType.BODY) continue;
            boolean url = type == HttpParameterType.URL;
            String loc = url ? "QUERY" : "FORM";
            String orig = urlDecode(prm.value());
            Pattern rx = c.profile.regexForName(prm.name());
            for (String[] ch : chars(c.profile)) {
                String v = orig + ch[0];
                out.add(contract(Profile.M_CHARS, loc, prm.name(), orig + ch[1],
                        c.base.withUpdatedParameters(param(type, prm.name(), v)), rx, v));
            }
            if (c.mode == Profile.Mode.WEB)
                for (String probe : WEB_PROBES)
                    out.add(contract(Profile.M_CHARS, loc, prm.name(), orig + probe,
                            c.base.withUpdatedParameters(param(type, prm.name(), orig + probe)), rx, orig + probe));
            out.add(contract(Profile.M_CHARS, loc, prm.name(), "(vacío)", c.base.withUpdatedParameters(param(type, prm.name(), "")), rx, ""));
            out.add(contract(Profile.M_CHARS, loc, prm.name(), "A x 5000", c.base.withUpdatedParameters(param(type, prm.name(), LONG_VALUE)), rx, LONG_VALUE));
        }
    }

    static HttpParameter param(HttpParameterType type, String name, String rawValue) {
        String enc = URLEncoder.encode(rawValue, StandardCharsets.UTF_8);
        return switch (type) {
            case BODY -> HttpParameter.bodyParameter(name, enc);
            case COOKIE -> HttpParameter.cookieParameter(name, rawValue);
            default -> HttpParameter.urlParameter(name, enc);
        };
    }

    static String urlDecode(String s) {
        try { return URLDecoder.decode(s, StandardCharsets.UTF_8); } catch (Exception e) { return s; }
    }

    /** Con regex de contrato decide la expectativa; sin regex compara con la línea base. */
    static TestCase contract(String module, String loc, String param, String payload, HttpRequest req, Pattern rx, String value) {
        TestCase t;
        if (rx == null) {
            t = new TestCase(module, loc, param, payload, req, Expect.PROBE, "Sin regex de contrato para este campo");
        } else {
            boolean ok = rx.matcher(value).matches();
            t = new TestCase(module, loc, param, payload, req, ok ? Expect.ACCEPT : Expect.REJECT, "Regex: " + rx.pattern())
                    .contract(ok ? Contract.CONFORME : Contract.NO_CONFORME);
        }
        return t.reflect(value);
    }

    // ---------- Tipos ----------

    private static void jsonTypes(Context c, List<TestCase> out) {
        List<List<Object>> leaves = new ArrayList<>();
        Json.leafPaths(c.json, new ArrayList<>(), leaves);
        for (List<Object> path : leaves) {
            Object orig = Json.get(c.json, path);
            String name = Json.pathToString(path);
            Pattern rx = c.profile.regexForField(path);
            List<Object[]> vals = new ArrayList<>(); // {valor, etiqueta, siempreInválido}
            vals.add(new Object[]{null, "null", true});
            vals.add(new Object[]{new ArrayList<>(), "[] (arreglo)", true});
            vals.add(new Object[]{new LinkedHashMap<>(), "{} (objeto)", true});
            vals.add(new Object[]{Boolean.TRUE, "true", false});
            vals.add(new Object[]{new Json.Num("0"), "0", false});
            vals.add(new Object[]{new Json.Num("-1"), "-1", false});
            vals.add(new Object[]{new Json.Num("99999999999999999999999999"), "número enorme", true});
            vals.add(new Object[]{new Json.Num("1e309"), "1e309 (desborde)", true});
            vals.add(new Object[]{new Json.Num("0.0000001"), "decimal mínimo", false});
            if (orig instanceof Json.Num n) vals.add(new Object[]{n.raw(), "\"" + n.raw() + "\" (número como texto)", false});
            if (orig instanceof String s && s.matches("-?\\d+(\\.\\d+)?")) vals.add(new Object[]{new Json.Num(s), s + " (texto como número)", false});
            for (Object[] v : vals) {
                HttpRequest req = c.base.withBody(Json.write(Json.with(c.json, path, v[0])));
                boolean bad = (Boolean) v[2];
                if (rx != null) {
                    boolean ok = !bad && v[0] != null && rx.matcher(String.valueOf(v[0])).matches();
                    out.add(new TestCase(Profile.M_JSON_TYPES, "JSON", name, (String) v[1], req, ok ? Expect.ACCEPT : Expect.REJECT,
                            "Regex: " + rx.pattern()).contract(ok ? Contract.CONFORME : Contract.NO_CONFORME));
                } else {
                    out.add(new TestCase(Profile.M_JSON_TYPES, "JSON", name, (String) v[1], req,
                            bad ? Expect.REJECT : Expect.PROBE, "Tipo original: " + typeName(orig)));
                }
            }
        }
    }

    private static String typeName(Object o) {
        if (o == null) return "null";
        if (o instanceof String) return "texto";
        if (o instanceof Json.Num) return "número";
        if (o instanceof Boolean) return "booleano";
        return o.getClass().getSimpleName();
    }

    // ---------- Asignación masiva ----------

    static String extraValue(String f) {
        String l = f.toLowerCase(Locale.ROOT);
        return l.startsWith("is") ? "true" : l.equals("role") ? "ADMIN" : l.equals("status") ? "APROBADO" : "1";
    }

    @SuppressWarnings("unchecked")
    private static void massAssignment(Context c, List<TestCase> out) {
        Expect e = c.profile.rejectUnknownFields ? Expect.REJECT : Expect.PROBE;
        // Raíz y cada objeto anidado de primer nivel (ej. cliente.isAdmin)
        List<List<Object>> targets = new ArrayList<>();
        targets.add(new ArrayList<>());
        for (Map.Entry<String, Object> en : ((Map<String, Object>) c.json).entrySet())
            if (en.getValue() instanceof Map) targets.add(new ArrayList<>(List.of(en.getKey())));
        for (List<Object> base : targets) {
            for (String f : c.profile.extraFields) {
                String sv = extraValue(f);
                Object val = sv.equals("true") ? Boolean.TRUE : sv;
                List<Object> path = new ArrayList<>(base);
                path.add(f);
                out.add(new TestCase(Profile.M_MASS, "JSON", Json.pathToString(path), String.valueOf(val),
                        c.base.withBody(Json.write(Json.with(c.json, path, val))), e,
                        "Campo no definido en el contrato; si se acepta, verificar si se procesó"));
            }
        }
    }

    // ---------- Estructura ----------

    private static void structure(Context c, List<TestCase> out) {
        String t = c.body.trim();
        if (c.json != null) {
            out.add(new TestCase(Profile.M_STRUCT, "BODY", "cuerpo", "JSON truncado",
                    c.base.withBody(t.substring(0, Math.max(0, t.length() - 1))), Expect.REJECT, "JSON malformado"));
            out.add(new TestCase(Profile.M_STRUCT, "BODY", "cuerpo", "Envuelto en arreglo",
                    c.base.withBody("[" + t + "]"), Expect.REJECT, "Raíz de tipo distinto"));
            if (c.json instanceof Map<?, ?> m && !m.isEmpty()) {
                StringBuilder q = new StringBuilder();
                Json.quote(m.keySet().iterator().next().toString(), q);
                out.add(new TestCase(Profile.M_STRUCT, "BODY", m.keySet().iterator().next().toString(), "Clave duplicada",
                        c.base.withBody(t.substring(0, t.length() - 1) + "," + q + ":\"dup-appsec\"}"), Expect.PROBE,
                        "Clave repetida: revisar qué valor toma el backend"));
                String deep = "{\"a\":".repeat(2000) + "1" + "}".repeat(2000);
                out.add(new TestCase(Profile.M_STRUCT, "BODY", "appsecDepth", "Anidamiento x2000",
                        c.base.withBody(t.substring(0, t.length() - 1) + ",\"appsecDepth\":" + deep + "}"),
                        c.profile.rejectUnknownFields ? Expect.REJECT : Expect.PROBE, "Profundidad excesiva"));
            }
        }
        if (!t.isEmpty() && c.mode != Profile.Mode.WEB) {
            out.add(new TestCase(Profile.M_STRUCT, "BODY", "cuerpo", "(cuerpo vacío)", c.base.withBody(""), Expect.REJECT, "Cuerpo vacío"));
            for (String ct : List.of("text/plain", "application/xml", "application/x-www-form-urlencoded"))
                out.add(new TestCase(Profile.M_STRUCT, "HEADER", "Content-Type", ct, c.base.withHeader("Content-Type", ct),
                        Expect.REJECT, "Content-Type distinto al del contrato"));
        }
    }
}
