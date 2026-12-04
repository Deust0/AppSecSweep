package com.blackcore.appsecsweep.util;

import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Enmascara credenciales y datos sensibles antes de que salgan de Burp (portapapeles, CSV, JSON, curl).
 * Lo que se queda dentro de Burp (historial del proyecto, Repeater, Organizer) no se altera.
 */
public final class Redactor {
    private Redactor() {}

    static final List<String> SECRET_HEADERS = List.of("authorization", "proxy-authorization", "cookie", "set-cookie",
            "x-api-key", "x-session", "ocp-apim-subscription-key", "x-auth-token", "x-access-token", "x-csrf-token",
            "x-xsrf-token", "x-amz-security-token", "x-client-secret");

    private static final Pattern HEADER = Pattern.compile("(?im)^([A-Za-z0-9-]+)[ \\t]*:[ \\t]*(.*)$");

    private static final String FIELDS = "password|passwd|pass|pwd|contrasena|contraseña|clave|secret|client_secret|token|access_token|"
            + "refresh_token|id_token|apikey|api_key|pin|otp|cvv|cvc|card_?number|numero_?tarjeta|tarjeta|private_?key|session_?id";
    private static final Pattern JSON_FIELD = Pattern.compile("(?i)(\"(?:" + FIELDS + ")\"\\s*:\\s*)\"((?:[^\"\\\\]|\\\\.)*)\"");
    private static final Pattern FORM_FIELD = Pattern.compile("(?i)((?:^|[?&])(?:" + FIELDS + ")=)([^&\\s]*)");
    private static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}(?:\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)?");

    public static String mask(String v) {
        if (v == null || v.isEmpty()) return v;
        String t = v.trim();
        int keep = Math.min(4, t.length() / 4);
        return t.substring(0, keep) + "…[REDACTADO " + t.length() + "]";
    }

    /** Enmascara un mensaje HTTP completo (request o response en texto). */
    public static String redactMessage(String raw) {
        if (raw == null) return null;
        int split = raw.indexOf("\r\n\r\n");
        if (split < 0) split = raw.indexOf("\n\n");
        String head = split < 0 ? raw : raw.substring(0, split);
        String body = split < 0 ? "" : raw.substring(split);
        StringBuilder out = new StringBuilder();
        Matcher m = HEADER.matcher(head);
        while (m.find()) {
            String name = m.group(1).toLowerCase(Locale.ROOT);
            String value = m.group(2);
            String repl = SECRET_HEADERS.contains(name) ? m.group(1) + ": " + maskHeader(name, value) : m.group(0);
            m.appendReplacement(out, Matcher.quoteReplacement(repl));
        }
        m.appendTail(out);
        String firstLine = out.toString();
        return redactText(firstLine) + redactText(body);
    }

    private static String maskHeader(String name, String value) {
        if (name.equals("authorization") || name.equals("proxy-authorization")) {
            int sp = value.indexOf(' ');
            return sp > 0 ? value.substring(0, sp + 1) + mask(value.substring(sp + 1)) : mask(value);
        }
        if (name.equals("cookie") || name.equals("set-cookie")) {
            StringBuilder b = new StringBuilder();
            for (String part : value.split(";")) {
                if (b.length() > 0) b.append(";");
                int eq = part.indexOf('=');
                boolean attr = name.equals("set-cookie") && b.length() > 0;
                b.append(eq > 0 && !attr ? part.substring(0, eq + 1) + mask(part.substring(eq + 1)) : part);
            }
            return b.toString();
        }
        return mask(value);
    }

    /** Enmascara campos sensibles en JSON/form y tokens JWT/JWE en cualquier texto. */
    public static String redactText(String s) {
        if (s == null) return null;
        String r = replace(JSON_FIELD, s, m -> m.group(1) + "\"" + mask(m.group(2)) + "\"");
        r = replace(FORM_FIELD, r, m -> m.group(1) + mask(m.group(2)));
        r = replace(JWT, r, m -> mask(m.group()));
        return r;
    }

    private interface Fn { String apply(Matcher m); }

    private static String replace(Pattern p, String s, Fn fn) {
        Matcher m = p.matcher(s);
        StringBuilder b = new StringBuilder();
        while (m.find()) m.appendReplacement(b, Matcher.quoteReplacement(fn.apply(m)));
        m.appendTail(b);
        return b.toString();
    }
}
