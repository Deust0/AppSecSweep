package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;
import com.blackcore.appsecsweep.util.Json;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * HTTP Parameter Pollution (GET y POST, form y JSON) y asignación masiva en parámetros tradicionales.
 * El valor contaminado es "appsec_hpp": si aparece en la respuesta, el backend tomó el duplicado.
 */
public final class ParamPollution {
    private ParamPollution() {}

    public static final String TOKEN = "appsec_hpp";

    public static void generate(Context c, List<TestCase> out) {
        if (c.on(Profile.M_HPP)) {
            query(c, out);
            form(c, out);
            json(c, out);
        }
        if (c.on(Profile.M_MASS)) massParams(c, out);
    }

    private static void query(Context c, List<TestCase> out) {
        String full = c.base.path();
        int q = full.indexOf('?');
        if (q < 0) return;
        String path = full.substring(0, q);
        String query = full.substring(q + 1);
        for (ParsedHttpParameter p : c.base.parameters()) {
            if (p.type() != HttpParameterType.URL) continue;
            for (String[] v : variants(query, p.name(), p.value()))
                out.add(new TestCase(Profile.M_HPP, "QUERY", p.name(), v[1], c.base.withPath(path + "?" + v[0]), Expect.PROBE, v[2]));
        }
    }

    private static void form(Context c, List<TestCase> out) {
        String ct = String.valueOf(c.base.headerValue("Content-Type")).toLowerCase(Locale.ROOT);
        if (!ct.contains("x-www-form-urlencoded")) return;
        for (ParsedHttpParameter p : c.base.parameters()) {
            if (p.type() != HttpParameterType.BODY) continue;
            for (String[] v : variants(c.body, p.name(), p.value()))
                out.add(new TestCase(Profile.M_HPP, "FORM", p.name(), v[1], c.base.withBody(v[0]), Expect.PROBE, v[2]));
        }
    }

    /** {nuevaCadena, etiqueta, nota} */
    static List<String[]> variants(String qs, String name, String rawValue) {
        String n = URLEncoder.encode(name, StandardCharsets.UTF_8);
        String pair = name + "=" + rawValue;
        List<String[]> out = new ArrayList<>();
        out.add(new String[]{qs + "&" + n + "=" + TOKEN, name + "=…&" + name + "=" + TOKEN, "Duplicado al final: ¿el backend toma el último?"});
        out.add(new String[]{n + "=" + TOKEN + "&" + qs, name + "=" + TOKEN + "&" + name + "=…", "Duplicado al inicio: ¿el backend toma el primero?"});
        if (qs.contains(pair)) {
            out.add(new String[]{qs.replace(pair, n + "[]=" + rawValue + "&" + n + "[]=" + TOKEN), name + "[]=…&" + name + "[]=" + TOKEN,
                    "Notación de arreglo"});
            out.add(new String[]{qs.replace(pair, pair + "%26" + n + "%3D" + TOKEN), name + "=…%26" + name + "%3D" + TOKEN,
                    "Contaminación codificada (posible inyección en llamadas internas)"});
            out.add(new String[]{qs.replace(pair, pair + "," + TOKEN), name + "=…," + TOKEN, "Lista separada por comas"});
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static void json(Context c, List<TestCase> out) {
        if (!(c.json instanceof Map<?, ?> root)) return;
        String t = c.body.trim();
        int n = 0;
        for (String key : ((Map<String, Object>) root).keySet()) {
            if (n++ >= 25) break;
            StringBuilder q = new StringBuilder();
            Json.quote(key, q);
            out.add(new TestCase(Profile.M_HPP, "JSON", key, "clave duplicada = \"" + TOKEN + "\"",
                    c.base.withBody(t.substring(0, t.length() - 1) + "," + q + ":\"" + TOKEN + "\"}"), Expect.PROBE,
                    "Clave JSON duplicada: ¿qué valor procesa el backend? (diferencias entre parsers)"));
            Object v = ((Map<String, Object>) root).get(key);
            if (!(v instanceof Map) && !(v instanceof List)) {
                List<Object> arr = new ArrayList<>();
                arr.add(v);
                arr.add(TOKEN);
                out.add(new TestCase(Profile.M_HPP, "JSON", key, "[original, \"" + TOKEN + "\"]",
                        c.base.withBody(Json.write(Json.with(c.json, List.of(key), arr))), Expect.REJECT,
                        "Valor escalar enviado como arreglo"));
            }
        }
    }

    /** Asignación masiva en query (GET) y form (POST tradicional). */
    private static void massParams(Context c, List<TestCase> out) {
        String ct = String.valueOf(c.base.headerValue("Content-Type")).toLowerCase(Locale.ROOT);
        boolean form = ct.contains("x-www-form-urlencoded");
        boolean get = c.base.method().equalsIgnoreCase("GET");
        if (!form && !get && c.json != null) return; // JSON: lo cubre InputMutators
        Expect e = c.profile.rejectUnknownFields ? Expect.REJECT : Expect.PROBE;
        for (String f : c.profile.extraFields) {
            String val = InputMutators.extraValue(f);
            String pair = URLEncoder.encode(f, StandardCharsets.UTF_8) + "=" + URLEncoder.encode(val, StandardCharsets.UTF_8);
            HttpRequest req;
            String loc;
            if (form) {
                req = c.base.withBody(c.body.isEmpty() ? pair : c.body + "&" + pair);
                loc = "FORM";
            } else {
                String p = c.base.path();
                req = c.base.withPath(p + (p.contains("?") ? "&" : "?") + pair);
                loc = "QUERY";
            }
            out.add(new TestCase(Profile.M_MASS, loc, f, val, req, e, "Parámetro no definido; si se acepta, verificar si se procesó"));
        }
    }
}
