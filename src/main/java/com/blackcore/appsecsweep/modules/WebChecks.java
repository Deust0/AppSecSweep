package com.blackcore.appsecsweep.modules;

import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result.Verdict;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;

import java.util.*;

/**
 * Seguridad web:
 * - Pasivo (sobre la respuesta de la línea base, sin enviar requests): HSTS, CSP, clickjacking, nosniff,
 *   Referrer-Policy, Cache-Control, divulgación de versión y flags de cookies.
 * - Activo: CORS con orígenes no confiables.
 */
public final class WebChecks {
    private WebChecks() {}

    /** Resultado de un chequeo pasivo. */
    public record Check(String param, String observed, Verdict verdict, String reason) {}

    /**
     * @param headers   cabeceras de la respuesta base (nombre en minúsculas → valor; varias se unen con "\n")
     * @param https     si el request es HTTPS
     */
    public static List<Check> passive(Map<String, String> headers, boolean https, Profile.Mode mode, java.util.regex.Pattern sessionCookie) {
        List<Check> out = new ArrayList<>();
        boolean web = mode == Profile.Mode.WEB;
        String ct = headers.getOrDefault("content-type", "");
        boolean html = ct.toLowerCase(Locale.ROOT).contains("html");

        // HSTS
        if (https) {
            String hsts = headers.get("strict-transport-security");
            if (hsts == null) out.add(new Check("Strict-Transport-Security", "(ausente)", Verdict.FALLA, "Falta HSTS en respuesta HTTPS"));
            else {
                long maxAge = parseMaxAge(hsts);
                out.add(maxAge >= 15552000
                        ? new Check("Strict-Transport-Security", hsts, Verdict.CONTROL_OK, "HSTS presente (max-age ≥ 180 días)")
                        : new Check("Strict-Transport-Security", hsts, Verdict.REVISAR, "HSTS con max-age bajo (" + maxAge + ")"));
            }
        }
        // nosniff
        String xcto = headers.get("x-content-type-options");
        out.add(xcto != null && xcto.toLowerCase(Locale.ROOT).contains("nosniff")
                ? new Check("X-Content-Type-Options", xcto, Verdict.CONTROL_OK, "nosniff presente")
                : new Check("X-Content-Type-Options", "(ausente)", web ? Verdict.FALLA : Verdict.REVISAR, "Falta X-Content-Type-Options: nosniff"));

        // CSP y clickjacking (solo web/HTML)
        if (web || html) {
            String csp = headers.get("content-security-policy");
            if (csp == null) out.add(new Check("Content-Security-Policy", "(ausente)", Verdict.FALLA, "Falta Content-Security-Policy"));
            else {
                String l = csp.toLowerCase(Locale.ROOT);
                List<String> weak = new ArrayList<>();
                if (l.contains("'unsafe-inline'")) weak.add("'unsafe-inline'");
                if (l.contains("'unsafe-eval'")) weak.add("'unsafe-eval'");
                if (l.matches("(?s).*(script-src|default-src)[^;]*\\s\\*[\\s;].*") || l.matches("(?s).*(script-src|default-src)[^;]*\\s\\*$")) weak.add("comodín *");
                out.add(weak.isEmpty() ? new Check("Content-Security-Policy", shorten(csp), Verdict.CONTROL_OK, "CSP presente")
                        : new Check("Content-Security-Policy", shorten(csp), Verdict.REVISAR, "CSP débil: " + String.join(", ", weak)));
            }
            String xfo = headers.get("x-frame-options");
            boolean fa = csp != null && csp.toLowerCase(Locale.ROOT).contains("frame-ancestors");
            out.add(xfo != null || fa
                    ? new Check("Clickjacking", xfo != null ? "X-Frame-Options: " + xfo : "CSP frame-ancestors", Verdict.CONTROL_OK, "Protección contra clickjacking presente")
                    : new Check("Clickjacking", "(ausente)", Verdict.FALLA, "Sin X-Frame-Options ni CSP frame-ancestors"));
            String rp = headers.get("referrer-policy");
            out.add(rp != null ? new Check("Referrer-Policy", rp, Verdict.CONTROL_OK, "Referrer-Policy presente")
                    : new Check("Referrer-Policy", "(ausente)", Verdict.REVISAR, "Falta Referrer-Policy"));
        }

        // Cache de respuestas
        String cc = headers.get("cache-control");
        boolean noStore = cc != null && cc.toLowerCase(Locale.ROOT).contains("no-store");
        out.add(noStore ? new Check("Cache-Control", cc, Verdict.CONTROL_OK, "no-store presente")
                : new Check("Cache-Control", cc == null ? "(ausente)" : cc, Verdict.REVISAR,
                "Sin no-store: confirmar que la respuesta no contenga datos sensibles"));

        // Divulgación de versión
        for (String h : List.of("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-application-context")) {
            String v = headers.get(h);
            if (v == null) continue;
            boolean version = v.matches("(?s).*\\d+\\.\\d+.*") || !h.equals("server");
            out.add(new Check(canonical(h), v, version ? Verdict.REVISAR : Verdict.INFO,
                    version ? "Divulga tecnología o versión" : "Divulga el servidor sin versión"));
        }

        // Cookies
        String sc = headers.get("set-cookie");
        if (sc != null) {
            for (String cookie : sc.split("\n")) {
                String name = cookie.split("=", 2)[0].trim();
                String l = cookie.toLowerCase(Locale.ROOT);
                boolean session = sessionCookie.matcher(name).matches();
                List<String> missing = new ArrayList<>();
                if (https && !l.contains("; secure") && !l.contains(";secure")) missing.add("Secure");
                if (!l.contains("httponly")) missing.add("HttpOnly");
                if (!l.contains("samesite")) missing.add("SameSite");
                if (l.contains("samesite=none") && !l.contains("secure")) missing.add("Secure (requerido por SameSite=None)");
                out.add(missing.isEmpty()
                        ? new Check("Cookie " + name, "flags completos", Verdict.CONTROL_OK, "Secure, HttpOnly y SameSite presentes")
                        : new Check("Cookie " + name, "falta: " + String.join(", ", missing),
                        session ? Verdict.FALLA : Verdict.REVISAR, "Cookie " + (session ? "de sesión " : "") + "sin " + String.join(", ", missing)));
            }
        }
        return out;
    }

    /** Pruebas CORS activas. */
    public static void cors(Context c, List<TestCase> out) {
        if (!c.on(Profile.M_WEB)) return;
        String host = c.base.httpService().host();
        for (String origin : List.of("https://" + Payloads.CANARY_DOMAIN, "null", "https://" + host + "." + Payloads.CANARY_DOMAIN, "https://" + Payloads.CANARY_DOMAIN.replace(".invalid", "") + host + ".invalid")) {
            out.add(new TestCase(Profile.M_WEB, "CORS", "Origin", origin, c.base.withHeader("Origin", origin),
                    Expect.REJECT, "El servidor no debe confiar en orígenes arbitrarios"));
        }
    }

    private static long parseMaxAge(String hsts) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?i)max-age=\"?(\\d+)").matcher(hsts);
        return m.find() ? Long.parseLong(m.group(1)) : 0;
    }

    private static String canonical(String h) {
        StringBuilder b = new StringBuilder();
        for (String p : h.split("-")) {
            if (b.length() > 0) b.append('-');
            b.append(Character.toUpperCase(p.charAt(0))).append(p.substring(1));
        }
        return b.toString();
    }

    private static String shorten(String s) { return s.length() > 80 ? s.substring(0, 80) + "…" : s; }
}
