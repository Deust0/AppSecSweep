package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;
import com.blackcore.appsecsweep.util.Json;

import java.util.*;

/**
 * Inyecciones con indicadores (SSTI, SQL, NoSQL, comandos, LDAP, XPath, CRLF, formato,
 * redirección abierta, SSRF local, XXE con entidad interna y prototype pollution).
 */
public final class Injections {
    private Injections() {}

    private static final Set<String> REPLACE = Set.of("Redirección abierta", "SSRF (solo red local del servidor)", "NoSQL");

    public static void generate(Context c, List<TestCase> out) {
        if (!c.on(Profile.M_INJECTION)) return;
        List<Payloads.Injection> list = new ArrayList<>(Payloads.INJECTIONS);
        list.addAll(c.profile.extraInjections);

        if (c.markers != null && !c.markers.isEmpty()) {
            for (Markers.Point p : c.markers.points) {
                boolean urlish = Payloads.URL_PARAM.matcher(p.original()).matches() || p.original().startsWith("http") || p.original().startsWith("/");
                for (Payloads.Injection inj : list) {
                    if (inj.ctx() == Payloads.Ctx.URL_PARAM && !urlish) continue;
                    HttpRequest r;
                    if (inj.ctx() == Payloads.Ctx.JSON_RAW) {
                        if (p.where() != Markers.Where.BODY_JSON_RAW) continue;
                        r = c.markers.withRaw(p, inj.payload());
                    } else {
                        if (p.where() == Markers.Where.HEADER && inj.payload().contains("\n")) continue;
                        r = c.markers.with(p, value(inj, p.original()));
                    }
                    out.add(tc(inj, "MARCADOR", p.label(), r));
                }
            }
            xxe(c, out);
            return;
        }

        // JSON
        if (c.json != null) {
            List<List<Object>> leaves = new ArrayList<>();
            Json.leafPaths(c.json, new ArrayList<>(), leaves);
            for (List<Object> path : leaves) {
                Object orig = Json.get(c.json, path);
                String o = orig == null ? "" : orig.toString();
                String name = Json.pathToString(path);
                boolean urlish = Payloads.URL_PARAM.matcher(Json.leafName(path)).matches() || o.startsWith("http") || o.startsWith("/");
                for (Payloads.Injection inj : list) {
                    if (inj.ctx() == Payloads.Ctx.URL_PARAM && !urlish) continue;
                    Object v = inj.ctx() == Payloads.Ctx.JSON_RAW ? new Json.Raw(inj.payload()) : value(inj, o);
                    out.add(tc(inj, "JSON", name, c.base.withBody(Json.write(Json.with(c.json, path, v)))));
                }
            }
            prototypePollution(c, out);
        }
        // Parámetros tradicionales (query / form)
        for (ParsedHttpParameter prm : c.base.parameters()) {
            HttpParameterType type = prm.type();
            if (type != HttpParameterType.URL && type != HttpParameterType.BODY) continue;
            String o = InputMutators.urlDecode(prm.value());
            boolean urlish = Payloads.URL_PARAM.matcher(prm.name()).matches() || o.startsWith("http") || o.startsWith("/");
            for (Payloads.Injection inj : list) {
                if (inj.ctx() == Payloads.Ctx.JSON_RAW) continue;
                if (inj.ctx() == Payloads.Ctx.URL_PARAM && !urlish) continue;
                out.add(tc(inj, type == HttpParameterType.URL ? "QUERY" : "FORM", prm.name(),
                        c.base.withUpdatedParameters(InputMutators.param(type, prm.name(), value(inj, o)))));
            }
            // NoSQL por nombre de parámetro: campo[$ne]=x
            out.add(new TestCase(Profile.M_INJECTION, type == HttpParameterType.URL ? "QUERY" : "FORM", prm.name(),
                    "NoSQL: " + prm.name() + "[$ne]=", renameParam(c, prm, prm.name() + "[$ne]"), Expect.PROBE, "NoSQL")
                    .indicators(Payloads.NOSQL_ERRORS));
        }
        xxe(c, out);
    }

    private static String value(Payloads.Injection inj, String original) {
        return REPLACE.contains(inj.category()) ? inj.payload() : original + inj.payload();
    }

    private static TestCase tc(Payloads.Injection inj, String loc, String param, HttpRequest r) {
        return new TestCase(Profile.M_INJECTION, loc, param, inj.category() + ": " + inj.payload(), r, Expect.PROBE, inj.category())
                .indicators(inj.indicators());
    }

    private static HttpRequest renameParam(Context c, ParsedHttpParameter prm, String newName) {
        if (prm.type() == HttpParameterType.URL) {
            String p = c.base.path();
            return c.base.withPath(p.replaceFirst("([?&])" + java.util.regex.Pattern.quote(prm.name()) + "=", "$1" + newName.replace("$", "\\$") + "="));
        }
        return c.base.withBody(c.body.replaceFirst("(^|&)" + java.util.regex.Pattern.quote(prm.name()) + "=", "$1" + newName.replace("$", "\\$") + "="));
    }

    /** XXE seguro: solo entidad INTERNA. Si la respuesta contiene "asw17381", el parser expande entidades. */
    private static void xxe(Context c, List<TestCase> out) {
        String m = c.base.method().toUpperCase(Locale.ROOT);
        if (m.equals("GET") || m.equals("HEAD")) return;
        String ct = String.valueOf(c.base.headerValue("Content-Type")).toLowerCase(Locale.ROOT);
        if (!(c.json != null || ct.contains("xml"))) return;
        String xml = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY asw \"asw\">]><r><a>&asw;" + Payloads.CALC + "</a></r>";
        for (String type : List.of("application/xml", "text/xml")) {
            out.add(new TestCase(Profile.M_INJECTION, "BODY", "cuerpo", "XXE (entidad interna) " + type,
                    c.base.withHeader("Content-Type", type).withBody(xml), Expect.PROBE, "XXE")
                    .indicators(List.of("asw" + Payloads.CALC)));
        }
    }

    /** Prototype pollution (Node.js): __proto__ / constructor.prototype. */
    private static void prototypePollution(Context c, List<TestCase> out) {
        if (!(c.json instanceof Map)) return;
        String t = c.body.trim();
        String base = t.substring(0, t.length() - 1);
        out.add(new TestCase(Profile.M_INJECTION, "JSON", "__proto__", "Prototype pollution: __proto__",
                c.base.withBody(base + ",\"__proto__\":{\"asw" + Payloads.CALC + "\":true}}"), Expect.PROBE, "Prototype pollution")
                .indicators(List.of("asw" + Payloads.CALC)));
        out.add(new TestCase(Profile.M_INJECTION, "JSON", "constructor.prototype", "Prototype pollution: constructor.prototype",
                c.base.withBody(base + ",\"constructor\":{\"prototype\":{\"asw" + Payloads.CALC + "\":true}}}"), Expect.PROBE, "Prototype pollution")
                .indicators(List.of("asw" + Payloads.CALC)));
    }
}
