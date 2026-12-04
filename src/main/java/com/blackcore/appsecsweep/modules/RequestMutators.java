package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Contract;
import com.blackcore.appsecsweep.core.TestCase.Expect;

import java.util.*;
import java.util.regex.Pattern;

/** Cabeceras, cookies, métodos, autorización con sesión B e IDs en la ruta. */
public final class RequestMutators {
    private RequestMutators() {}

    private static final Set<String> CREDENTIAL_HEADERS = Set.of("authorization", "x-api-key", "x-session", "ocp-apim-subscription-key");

    public static void generate(Context c, List<TestCase> out) {
        if (c.on(Profile.M_HEADERS)) headers(c, out);
        if (c.on(Profile.M_COOKIES)) cookies(c, out);
        if (c.on(Profile.M_METHOD)) methods(c, out);
        if (c.on(Profile.M_AUTHZ) && !c.profile.sessionB.isEmpty()) authz(c, out);
        if (c.on(Profile.M_PATH_ID)) pathIds(c, out);
    }

    // ---------- Cabeceras ----------

    private static void headers(Context c, List<TestCase> out) {
        Profile p = c.profile;
        HttpRequest base = c.base;
        Set<String> seen = new HashSet<>();
        for (HttpHeader h : base.headers()) {
            String name = h.name();
            String lower = name.toLowerCase(Locale.ROOT);
            if (!seen.add(lower)) continue;
            boolean relevant = lower.startsWith("x-") || p.requiredHeaders.contains(lower) || CREDENTIAL_HEADERS.contains(lower);
            if (!relevant) continue;

            boolean required = p.requiredHeaders.contains(lower) || CREDENTIAL_HEADERS.contains(lower);
            boolean apimOnlyInMicro = c.mode != Profile.Mode.APIM && p.apimOnlyHeaders.contains(lower);
            Expect missing = required && !apimOnlyInMicro ? Expect.REJECT : Expect.PROBE;
            String noteMissing = apimOnlyInMicro
                    ? "Fuera de APIM: esta cabecera la valida APIM; confirmar que el micro no sea accesible sin pasar por APIM"
                    : (required ? "Cabecera obligatoria" : "Cabecera no marcada como obligatoria");

            out.add(new TestCase(Profile.M_HEADERS, "HEADER", name, "(eliminada)", base.withRemovedHeader(name), missing, noteMissing));
            out.add(new TestCase(Profile.M_HEADERS, "HEADER", name, "(vacía)", base.withHeader(name, ""), missing, noteMissing));

            Pattern rx = p.headerRegex.get(lower);
            String orig = h.value();
            List<String[]> values = new ArrayList<>();
            values.add(new String[]{"invalido-appsec", "invalido-appsec"});
            values.add(new String[]{"A".repeat(4096), "A x 4096"});
            for (String s : List.of("'", "\"", "<x>", ";", "../", "${7*7}", " OR 1=1"))
                values.add(new String[]{orig + s, orig + s});
            for (String[] v : values) {
                HttpRequest req = base.withHeader(name, v[0]);
                if (rx != null) {
                    boolean ok = rx.matcher(v[0]).matches();
                    out.add(new TestCase(Profile.M_HEADERS, "HEADER", name, v[1], req, ok ? Expect.ACCEPT : Expect.REJECT,
                            "Regex: " + rx.pattern()).contract(ok ? Contract.CONFORME : Contract.NO_CONFORME));
                } else if (CREDENTIAL_HEADERS.contains(lower) && !apimOnlyInMicro) {
                    out.add(new TestCase(Profile.M_HEADERS, "HEADER", name, v[1], req, Expect.REJECT, "Credencial alterada"));
                } else {
                    out.add(new TestCase(Profile.M_HEADERS, "HEADER", name, v[1], req, Expect.PROBE, "Sin regex de contrato"));
                }
            }
            out.add(new TestCase(Profile.M_HEADERS, "HEADER", name, "(duplicada)", base.withAddedHeader(name, "duplicado-appsec"),
                    Expect.PROBE, "Cabecera enviada dos veces con valores distintos"));
            if (lower.equals("x-channel"))
                for (String ch : p.channels)
                    if (!ch.equalsIgnoreCase(orig))
                        out.add(new TestCase(Profile.M_HEADERS, "HEADER", name, ch, base.withHeader(name, ch), Expect.PROBE,
                                "Cruce de canal: verificar que el recurso esté permitido para este canal"));
            if (lower.equals("x-device-ip"))
                for (String ip : List.of("127.0.0.1", "10.0.0.1", "1.1.1.1, 127.0.0.1"))
                    out.add(new TestCase(Profile.M_HEADERS, "HEADER", name, ip, base.withHeader(name, ip), Expect.PROBE, "Suplantación de IP de dispositivo"));
        }
        out.add(new TestCase(Profile.M_HEADERS, "HEADER", "X-Forwarded-For", "127.0.0.1",
                base.withHeader("X-Forwarded-For", "127.0.0.1"), Expect.PROBE, "Suplantación de IP de origen"));
        out.add(new TestCase(Profile.M_HEADERS, "HEADER", "X-Forwarded-Host", "appsec-sweep.invalid",
                base.withHeader("X-Forwarded-Host", "appsec-sweep.invalid"), Expect.PROBE, "X-Forwarded-Host: revisar si se refleja en enlaces o redirecciones"));
    }

    // ---------- Cookies ----------

    private static void cookies(Context c, List<TestCase> out) {
        for (ParsedHttpParameter prm : c.base.parameters()) {
            if (prm.type() != HttpParameterType.COOKIE) continue;
            boolean session = c.profile.sessionCookie.matcher(prm.name()).matches();
            Expect e = session ? Expect.REJECT : Expect.PROBE;
            String note = session ? "Cookie de sesión: sin ella debe rechazar o redirigir al login" : "Cookie no identificada como de sesión";
            out.add(new TestCase(Profile.M_COOKIES, "COOKIE", prm.name(), "(eliminada)", c.base.withRemovedParameters(prm), e, note));
            out.add(new TestCase(Profile.M_COOKIES, "COOKIE", prm.name(), "invalido-appsec",
                    c.base.withUpdatedParameters(InputMutators.param(HttpParameterType.COOKIE, prm.name(), "invalido-appsec")), e, note));
            String v = prm.value();
            if (v.length() > 8)
                out.add(new TestCase(Profile.M_COOKIES, "COOKIE", prm.name(), "(truncada)",
                        c.base.withUpdatedParameters(InputMutators.param(HttpParameterType.COOKIE, prm.name(), v.substring(0, v.length() - 4))), e, note));
        }
    }

    // ---------- Métodos ----------

    private static void methods(Context c, List<TestCase> out) {
        HttpRequest base = c.base;
        String m = base.method().toUpperCase(Locale.ROOT);
        out.add(new TestCase(Profile.M_METHOD, "REQUEST", "método", "TRACE", base.withMethod("TRACE"), Expect.REJECT, "TRACE debe estar deshabilitado"));
        out.add(new TestCase(Profile.M_METHOD, "REQUEST", "método", "OPTIONS", base.withMethod("OPTIONS"), Expect.PROBE, "Revisar Allow / CORS"));
        out.add(new TestCase(Profile.M_METHOD, "REQUEST", "método", "HEAD", base.withMethod("HEAD"), Expect.PROBE, "HEAD"));
        String other = m.equals("GET") ? "POST" : "GET";
        out.add(new TestCase(Profile.M_METHOD, "REQUEST", "método", other, base.withMethod(other),
                c.mode == Profile.Mode.WEB ? Expect.PROBE : Expect.REJECT, "Método no definido en el contrato"));
        out.add(new TestCase(Profile.M_METHOD, "HEADER", "X-HTTP-Method-Override", "DELETE",
                base.withHeader("X-HTTP-Method-Override", "DELETE"), Expect.PROBE, "Override de método: no debería cambiar el comportamiento"));
        // PUT/PATCH/DELETE reales se omiten a propósito: pueden modificar datos.
    }

    // ---------- Autorización ----------

    private static void authz(Context c, List<TestCase> out) {
        HttpRequest req = c.base;
        for (Map.Entry<String, String> e : c.profile.sessionB.entrySet()) req = req.withHeader(e.getKey(), e.getValue());
        out.add(new TestCase(Profile.M_AUTHZ, "HEADER", String.join(", ", c.profile.sessionB.keySet()), "Sesión B",
                req, Expect.REJECT, "El usuario B no debería obtener el recurso del usuario A"));
    }

    // ---------- IDs en la ruta ----------

    private static final Pattern NUM = Pattern.compile("\\d{1,18}");
    private static final Pattern UUID_RX = Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

    private static void pathIds(Context c, List<TestCase> out) {
        String full = c.base.path();
        int q = full.indexOf('?');
        String path = q >= 0 ? full.substring(0, q) : full;
        String query = q >= 0 ? full.substring(q) : "";
        String[] seg = path.split("/", -1);
        for (int i = 0; i < seg.length; i++) {
            List<String> variants = new ArrayList<>();
            if (NUM.matcher(seg[i]).matches() && !seg[i].matches("v\\d+")) {
                long n = Long.parseLong(seg[i]);
                variants.add(String.valueOf(n + 1));
                if (n > 0) variants.add(String.valueOf(n - 1));
                variants.add("0");
            } else if (UUID_RX.matcher(seg[i]).matches()) {
                variants.add("00000000-0000-0000-0000-000000000000");
            }
            for (String v : variants) {
                String[] copy = seg.clone();
                copy[i] = v;
                out.add(new TestCase(Profile.M_PATH_ID, "PATH", "segmento " + i + " (" + seg[i] + ")", v,
                        c.base.withPath(String.join("/", copy) + query), Expect.PROBE,
                        "Si responde 2xx con datos, verificar que el recurso pertenezca al usuario"));
            }
        }
    }
}
