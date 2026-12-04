package com.blackcore.appsecsweep.core;

import java.util.*;
import java.util.regex.Pattern;

import static com.blackcore.appsecsweep.core.Result.Verdict;

/** Decide si cada prueba es Control OK, Falla, Revisar o Info. */
public final class Classifier {
    private Classifier() {}

    public static final List<String> LEAK_MARKERS = List.of(
            "exception", "stacktrace", "stack trace", "at java.", "at org.", "at com.", "at sun.",
            "nullpointer", "sqlexception", "ora-0", "ora-1", "sqlstate", "syntax error", "jdbc", "hibernate",
            "traceback (most recent call last)", "system.web", "microsoft.data", "unhandled",
            "springframework", "com.fasterxml", "json parse error", "cannot deserialize",
            "unrecognized field", "whitelabel error page", "laravel", "symfony\\component", "fatal error",
            "warning: ", "parse error:", "undefined index", "on line ");

    public static final Set<Integer> REJECT_CODES = Set.of(400, 401, 403, 404, 405, 406, 409, 411, 413, 414, 415, 422, 429, 431, 501);

    static final Pattern LOGIN_REDIRECT = Pattern.compile("(?i).*(login|signin|sign_in|auth|sso|logout|session|error|denied|expired|unauthori).*");

    public record Baseline(int status, int length, String bodyLower) {}

    /** Datos de la respuesta que necesita el clasificador. body = texto plano si hubo JWE. */
    public record Resp(int status, int length, String body, Map<String, String> headers) {
        String header(String n) { return headers.get(n.toLowerCase(Locale.ROOT)); }
    }

    public record Verdicted(Verdict verdict, String reason) {}

    public static Verdicted classify(TestCase t, Resp r, Baseline base, Profile.Mode mode) {
        String low = r.body() == null ? "" : r.body().toLowerCase(Locale.ROOT);
        int status = r.status();

        if (t.expect == TestCase.Expect.NOT_EXPOSED) return discovery(t, r, low);
        if (Profile.M_WEB.equals(t.module) && "CORS".equals(t.location)) return cors(t, r);

        // 0) Indicadores específicos de la prueba (inyección, traversal, CRLF, redirección)
        for (String ind : t.indicators) {
            String il = ind.toLowerCase(Locale.ROOT);
            if (il.startsWith("header:")) {
                if (r.headers().containsKey(il.substring(7)))
                    return new Verdicted(Verdict.FALLA, t.note + ": la respuesta incluye la cabecera inyectada " + ind.substring(7));
            } else if (il.startsWith("location:")) {
                String loc = r.header("location");
                if (loc != null && loc.toLowerCase(Locale.ROOT).contains(il.substring(9)))
                    return new Verdicted(Verdict.FALLA, t.note + ": redirige a " + shorten(loc));
                if (low.contains("url=https://" + il.substring(9)) || low.contains("location.href=\"https://" + il.substring(9)))
                    return new Verdicted(Verdict.REVISAR, t.note + ": el dominio inyectado aparece en una redirección del cuerpo");
            } else if (low.contains(il) && (base == null || !base.bodyLower().contains(il))) {
                return new Verdicted(Verdict.FALLA, t.note + ": indicador \"" + ind + "\" en la respuesta");
            }
        }

        // 1) Fuga de información
        for (String m : LEAK_MARKERS) {
            if (low.contains(m) && (base == null || !base.bodyLower().contains(m)))
                return new Verdicted(Verdict.FALLA, "Posible fuga de información: la respuesta contiene \"" + m.trim() + "\"");
        }
        // 2) Error no controlado
        if (status >= 500 && status != 501) {
            if (base != null && base.status() >= 500)
                return new Verdicted(Verdict.REVISAR, "5xx, pero la línea base también respondió " + base.status());
            return new Verdicted(Verdict.FALLA, "Error no controlado (" + status + ")");
        }
        // 3) Reflejo sin codificar
        if (t.reflectionProbe != null && (t.reflectionProbe.contains("<") || t.reflectionProbe.contains(">"))
                && status < 400 && r.body() != null && r.body().contains(t.reflectionProbe)) {
            boolean html = String.valueOf(r.header("content-type")).toLowerCase(Locale.ROOT).contains("html");
            return new Verdicted(html ? Verdict.FALLA : Verdict.REVISAR,
                    "El valor se refleja sin codificar" + (html ? " en HTML (posible XSS)" : " en la respuesta"));
        }

        String location = r.header("location");
        boolean loginRedirect = status >= 300 && status < 400 && location != null && LOGIN_REDIRECT.matcher(location).matches();
        boolean rejected = REJECT_CODES.contains(status) || loginRedirect;
        boolean accepted = mode == Profile.Mode.WEB ? (status >= 200 && status < 300) || (status >= 300 && status < 400 && !loginRedirect)
                : status >= 200 && status < 400;
        boolean similar = base != null && similar(r.length(), base.length()) && status == base.status();
        String why = loginRedirect ? status + " → " + shorten(location) : String.valueOf(status);

        // 4) Reglas por módulo
        switch (t.module) {
            case Profile.M_AUTHZ -> {
                if (rejected) return ok("Sesión B rechazada (" + why + ")");
                if (accepted && similar) return new Verdicted(Verdict.FALLA, "Posible BOLA/BFLA: la sesión B obtiene una respuesta equivalente a la de A");
                if (accepted) return new Verdicted(Verdict.REVISAR, "Sesión B aceptada con respuesta distinta: validar el contenido");
            }
            case Profile.M_PATH_ID, Profile.M_ENCODED_ID -> {
                if (rejected) return ok("ID alterado rechazado (" + why + ")");
                if (accepted && similar && "Identidad".equals(t.note))
                    return ok("Recodificación sin cambios aceptada (control de la prueba)");
                if (accepted && similar) return new Verdicted(Verdict.REVISAR, "Otro ID aceptado con respuesta similar: verificar si devuelve datos de otro recurso");
                if (accepted) return new Verdicted(Verdict.REVISAR, "Otro ID aceptado (" + status + ", " + r.length() + " bytes): verificar pertenencia del recurso");
            }
            case Profile.M_BOUNDARY -> {
                if (accepted && t.note.startsWith("Monetario"))
                    return new Verdicted(Verdict.REVISAR, "Campo monetario aceptó un valor negativo o cero (" + status + "): validar la regla de negocio");
            }
            case Profile.M_HPP -> {
                if (accepted && low.contains("appsec_hpp"))
                    return new Verdicted(Verdict.REVISAR, "El backend usó/reflejó el valor contaminado (appsec_hpp): revisar qué parámetro procesa");
            }
            case Profile.M_JWE -> {
                if ("REPLAY".equals(t.location)) {
                    if (rejected) return ok("Reenvío rechazado (" + why + "): hay protección contra repetición");
                    if (accepted) return new Verdicted(Verdict.REVISAR, "El gatekeeper acepta el mismo JWE reenviado: validar si la operación permite replay");
                } else {
                    if (rejected) return ok("Gatekeeper rechazó el mensaje (" + why + ")");
                    if (accepted) return new Verdicted(Verdict.FALLA, "El gatekeeper aceptó un mensaje que debía rechazar (" + status + ")");
                }
            }
            default -> { }
        }

        // 5) Según la expectativa
        switch (t.expect) {
            case REJECT -> {
                if (rejected) return ok("Rechazado correctamente (" + why + ")");
                if (accepted) return new Verdicted(Verdict.FALLA, "Se esperaba rechazo y respondió " + status + ": falta validación");
            }
            case ACCEPT -> {
                if (accepted) return ok("Conforme a contrato y aceptado (" + status + ")");
                if (rejected) return new Verdicted(Verdict.INFO, "Conforme a contrato pero rechazado (" + why + "): validación más estricta o regla de negocio");
            }
            case PROBE -> {
                if (rejected) return ok("Rechazado (" + why + ")");
                if (accepted && similar) return new Verdicted(Verdict.INFO, "Aceptado con respuesta igual a la línea base");
                if (accepted) return new Verdicted(Verdict.REVISAR, "Aceptado con respuesta distinta a la línea base (" + status + ", " + r.length() + " bytes)");
            }
            default -> { }
        }
        return new Verdicted(Verdict.REVISAR, "Respuesta no clasificada (" + why + ")");
    }

    private static Verdicted ok(String reason) { return new Verdicted(Verdict.CONTROL_OK, reason); }

    private static Verdicted discovery(TestCase t, Resp r, String low) {
        int s = r.status();
        Baseline nf = t.soft404;
        if (s == 404 || s == 410 || s == 400) return ok("No expuesto (" + s + ")");
        if (nf != null && s == nf.status() && (similar(r.length(), nf.length()) || Math.abs(r.length() - nf.length()) < 64))
            return ok("No expuesto (misma respuesta que un recurso inexistente: " + s + ")");
        if (s == 401 || s == 403 || s == 407)
            return t.sensitive ? new Verdicted(Verdict.REVISAR, "Existe pero protegido (" + s + "): confirmar que no sea accesible por otra vía")
                    : new Verdicted(Verdict.INFO, "Existe pero protegido (" + s + ")");
        if (s >= 300 && s < 400) return new Verdicted(Verdict.INFO, "Redirección (" + s + " → " + shorten(r.header("location")) + ")");
        if (s >= 500) return new Verdicted(Verdict.REVISAR, "Error " + s + " al solicitar el recurso");
        if (s >= 200 && s < 300) {
            if (!t.markers.isEmpty()) {
                for (String m : t.markers)
                    if (low.contains(m.toLowerCase(Locale.ROOT)))
                        return new Verdicted(t.sensitive ? Verdict.FALLA : Verdict.REVISAR,
                                "Recurso expuesto: la respuesta contiene \"" + m + "\"");
                return new Verdicted(Verdict.INFO, "Responde " + s + " sin el contenido esperado (probable página genérica)");
            }
            return new Verdicted(t.sensitive ? Verdict.REVISAR : Verdict.INFO, "Accesible (" + s + ", " + r.length() + " bytes)");
        }
        return new Verdicted(Verdict.INFO, "Respuesta " + s);
    }

    private static Verdicted cors(TestCase t, Resp r) {
        String acao = r.header("access-control-allow-origin");
        boolean creds = "true".equalsIgnoreCase(String.valueOf(r.header("access-control-allow-credentials")).trim());
        if (acao == null) return ok("No devuelve Access-Control-Allow-Origin para el origen " + t.payload);
        acao = acao.trim();
        if (acao.equals(t.payload))
            return new Verdicted(creds ? Verdict.FALLA : Verdict.REVISAR,
                    "CORS refleja el origen " + t.payload + (creds ? " con Allow-Credentials: true" : " (sin credenciales)"));
        if (acao.equals("*"))
            return new Verdicted(creds ? Verdict.FALLA : Verdict.REVISAR, "CORS con comodín *" + (creds ? " y credenciales" : ""));
        return ok("CORS restringido a " + acao);
    }

    public static boolean similar(int a, int b) {
        int max = Math.max(Math.max(a, b), 1);
        return Math.abs(a - b) * 100 / max <= 10;
    }

    static String shorten(String s) {
        if (s == null) return "";
        return s.length() > 60 ? s.substring(0, 60) + "…" : s;
    }
}
