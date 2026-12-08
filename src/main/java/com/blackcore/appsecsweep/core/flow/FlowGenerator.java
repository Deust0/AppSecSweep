package com.blackcore.appsecsweep.core.flow;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Environment;
import com.blackcore.appsecsweep.core.Result.Verdict;
import com.blackcore.appsecsweep.crypto.Hybrid;
import com.blackcore.appsecsweep.util.Json;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

import static com.blackcore.appsecsweep.core.flow.Flow.CheckKind.*;

/**
 * Genera de 1 a 3 flujos a partir de un request (en texto plano), los más relevantes según lo que el request tiene:
 * cifrado del gatekeeper → replay e integridad; identificadores → IDOR/BOLA; credenciales → autenticación;
 * montos → reglas de negocio; campos de texto → confirmación de inyección SQL. Todos son no disruptivos
 * (sin sleep, callbacks ni sentencias que modifiquen datos).
 */
public final class FlowGenerator {
    private FlowGenerator() {}

    static final Pattern ID_NAME = Pattern.compile("(?i)(^id$|_id$|[a-z]Id$|^uuid$|cuenta|account|cliente|customer|usuario|user|documento|identificacion|^nro|numero|tarjeta|card)");
    static final Pattern AMOUNT_NAME = Pattern.compile("(?i)(monto|amount|importe|valor|total|precio|price|cantidad|quantity|saldo|cuota)");
    static final Pattern UUID = Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    static final String SQL_ERRORS = "(?i)(ORA-\\d{5}|SQLSTATE|SQL syntax|syntax error at or near|unterminated quoted string|quoted string not properly terminated"
            + "|Microsoft OLE DB|ODBC|SQLException|PSQLException|MySQLSyntaxError|SQLite3?::|near \\\"'\\\": syntax error|Incorrect syntax near)";

    /** Dónde está un valor del request. */
    enum Kind { JSON, QUERY, FORM, PATH }

    record Target(Kind kind, String name, List<Object> jsonPath, int segment, String value, boolean jsonString) {
        String label() { return kind == Kind.PATH ? "segmento " + (segment + 1) + " de la ruta" : name; }
    }

    /** Genera los flujos más relevantes (máximo {@code max}). */
    public static List<Flow> generate(HttpRequest logical, Environment env, int max) {
        List<Target> targets = targets(logical);
        List<Flow> out = new ArrayList<>();
        if (env != null && env.hasCrypto()) out.add(crypto(logical, env));
        targets.stream().filter(t -> isId(t)).findFirst().ifPresent(t -> out.add(idor(logical, t)));
        if (hasAuth(logical)) out.add(auth(logical));
        targets.stream().filter(t -> isAmount(t)).findFirst().ifPresent(t -> out.add(business(logical, t)));
        targets.stream().filter(t -> !isId(t) && !isAmount(t) && t.kind() != Kind.PATH).findFirst().ifPresent(t -> out.add(injection(logical, t)));
        if (out.isEmpty()) out.add(stability(logical));
        return new ArrayList<>(out.subList(0, Math.min(Math.max(1, max), out.size())));
    }

    // ======================================================================
    // Flujos
    // ======================================================================

    static Flow crypto(HttpRequest r, Environment env) {
        Flow f = base(r, "Gatekeeper: replay e integridad del cifrado",
                "Un mensaje cifrado válido no debería aceptarse dos veces ni con el JWE o el IV manipulados.");
        f.description = "Envía un mensaje cifrado nuevo y luego reutiliza su cable: replay exacto, tag del JWE alterado, IV del JWE distinto de x-iv y x-iv alterado.";
        Flow.Step s1 = step("Línea base (cifrado nuevo)", FlowRunner.template(r));
        s1.checks.add(new Flow.Check(REJECTED, "", Verdict.INFO, "La línea base fue rechazada: revisar el perfil de cifrado antes de interpretar los demás pasos"));
        f.steps.add(s1);
        Flow.Step rep = replay("Replay exacto del paso 1", Flow.WireMutation.REPLAY);
        rep.checks.add(new Flow.Check(ACCEPTED_SAME_AS, "1", Verdict.REVISAR, "Aceptó el mismo mensaje cifrado dos veces: sin protección anti-replay (nonce/timestamp/jti)"));
        f.steps.add(rep);
        boolean jwe = env.hasJwe() || env.hasHybrid() && (env.hybrid.content == Hybrid.ContentFormat.JWE_DIR || env.hybrid.placement == Hybrid.Placement.PARAMS_JWE);
        if (jwe) {
            Flow.Step tag = replay("Tag del JWE alterado", Flow.WireMutation.JWE_TAG);
            tag.checks.add(new Flow.Check(ACCEPTED, "", Verdict.FALLA, "Aceptó un JWE con el tag alterado: no verifica la integridad (AES-GCM)"));
            f.steps.add(tag);
        }
        if (env.hasHybrid() && jwe) {
            Flow.Step iv = replay("IV del JWE distinto de " + env.hybrid.ivName, Flow.WireMutation.JWE_IV_MISMATCH);
            iv.checks.add(new Flow.Check(ACCEPTED, "", Verdict.FALLA, "Aceptó un JWE cuyo IV no coincide con " + env.hybrid.ivName));
            f.steps.add(iv);
        }
        if (env.hasHybrid() && env.hybrid.carrier == Hybrid.Carrier.HEADER) {
            Flow.Step xiv = replay(env.hybrid.ivName + " alterado", Flow.WireMutation.XIV_ALTERED);
            xiv.checks.add(new Flow.Check(ACCEPTED, "", Verdict.FALLA, "Aceptó el mensaje con " + env.hybrid.ivName + " alterado"));
            f.steps.add(xiv);
            Flow.Step nk = replay("Sin " + env.hybrid.keyName, Flow.WireMutation.NO_XKEY);
            nk.checks.add(new Flow.Check(ACCEPTED, "", Verdict.FALLA, "Aceptó el mensaje sin " + env.hybrid.keyName));
            f.steps.add(nk);
        }
        return f;
    }

    static Flow idor(HttpRequest r, Target t) {
        Flow f = base(r, "IDOR / BOLA sobre " + t.label(), "Cambiar el identificador " + t.label() + " no debería devolver datos de otro cliente.");
        f.description = "Línea base con el ID original, el mismo request con otro ID y, si hay credenciales, otro ID sin credenciales.";
        f.vars.put("id", t.value());
        f.vars.put("id_otro", otherId(t.value()));
        String tpl = templatize(r, t, "id");
        Flow.Step s1 = step("Línea base (ID original {{id}})", tpl);
        s1.extract.add(new Flow.Extractor("base_status", "STATUS", ""));
        f.steps.add(s1);
        Flow.Step s2 = step("Otro ID ({{id_otro}})", tpl.replace("{{id}}", "{{id_otro}}"));
        s2.checks.add(new Flow.Check(ACCEPTED_DIFFERENT_FROM, "1", Verdict.REVISAR,
                "Devolvió datos distintos para otro identificador: confirmar si pertenecen a otro cliente (BOLA)"));
        s2.checks.add(new Flow.Check(BODY_MATCH, "\\Q{{id_otro}}\\E", Verdict.REVISAR, "La respuesta contiene el identificador ajeno"));
        s2.checks.add(new Flow.Check(ACCEPTED_SAME_AS, "1", Verdict.INFO, "Misma respuesta que la línea base: el backend podría ignorar el ID"));
        f.steps.add(s2);
        if (hasAuth(r)) {
            Flow.Step s3 = step("Otro ID sin credenciales", stripAuth(tpl.replace("{{id}}", "{{id_otro}}")));
            s3.checks.add(new Flow.Check(ACCEPTED, "", Verdict.FALLA, "Respondió 2xx a otro ID sin credenciales"));
            f.steps.add(s3);
        }
        return f;
    }

    static Flow auth(HttpRequest r) {
        Flow f = base(r, "Autenticación y sesión", "Sin credenciales o con un token alterado, el backend debe rechazar (401/403).");
        f.description = "Línea base, sin credenciales, token con la firma alterada y, si es JWT, alg=none.";
        String tpl = FlowRunner.template(r);
        f.steps.add(step("Línea base", tpl));
        Flow.Step s2 = step("Sin credenciales (sin Authorization ni Cookie)", stripAuth(tpl));
        s2.checks.add(new Flow.Check(ACCEPTED_SAME_AS, "1", Verdict.FALLA, "Misma respuesta que con credenciales: el recurso no exige autenticación"));
        s2.checks.add(new Flow.Check(ACCEPTED, "", Verdict.REVISAR, "Respondió 2xx sin credenciales"));
        f.steps.add(s2);
        String token = authValue(r);
        if (token != null) {
            f.vars.put("token_alterado", alterToken(token));
            Flow.Step s3 = step("Token con la firma alterada", replaceAuth(tpl, "{{token_alterado}}"));
            s3.checks.add(new Flow.Check(ACCEPTED, "", Verdict.FALLA, "Aceptó un token alterado: la firma no se verifica"));
            f.steps.add(s3);
            String none = noneJwt(token);
            if (none != null) {
                f.vars.put("token_none", none);
                Flow.Step s4 = step("JWT con alg=none", replaceAuth(tpl, "{{token_none}}"));
                s4.checks.add(new Flow.Check(ACCEPTED, "", Verdict.FALLA, "Aceptó un JWT sin firma (alg=none)"));
                f.steps.add(s4);
            }
        }
        return f;
    }

    static Flow business(HttpRequest r, Target t) {
        Flow f = base(r, "Regla de negocio sobre " + t.label(), "Montos negativos, cero o con más decimales de los permitidos deben rechazarse.");
        f.description = "Línea base y el mismo request con " + t.label() + " = -1, 0 y 0.001.";
        f.vars.put("monto", t.value());
        f.vars.put("monto_negativo", t.kind() == Kind.QUERY || t.kind() == Kind.FORM ? enc("-1") : "-1");
        f.vars.put("monto_cero", "0");
        f.vars.put("monto_decimales", "0.001");
        String tpl = templatize(r, t, "monto");
        f.steps.add(step("Línea base ({{monto}})", tpl));
        Flow.Step neg = step("Monto negativo", tpl.replace("{{monto}}", "{{monto_negativo}}"));
        neg.checks.add(new Flow.Check(ACCEPTED, "", Verdict.REVISAR, "Aceptó un monto negativo: validar la regla de negocio"));
        neg.checks.add(new Flow.Check(ACCEPTED_SAME_AS, "1", Verdict.FALLA, "Procesó el monto negativo igual que el monto válido"));
        f.steps.add(neg);
        Flow.Step zero = step("Monto cero", tpl.replace("{{monto}}", "{{monto_cero}}"));
        zero.checks.add(new Flow.Check(ACCEPTED, "", Verdict.REVISAR, "Aceptó un monto cero"));
        f.steps.add(zero);
        Flow.Step dec = step("Monto con 3 decimales", tpl.replace("{{monto}}", "{{monto_decimales}}"));
        dec.checks.add(new Flow.Check(ACCEPTED, "", Verdict.REVISAR, "Aceptó más decimales de los permitidos (redondeo/precisión)"));
        f.steps.add(dec);
        return f;
    }

    static Flow injection(HttpRequest r, Target t) {
        Flow f = base(r, "Confirmación de inyección SQL en " + t.label(),
                "Si una comilla impar rompe la consulta y una par la recupera, el valor se concatena en SQL.");
        f.description = "Línea base, comilla simple, dos comillas y concatenación de cadenas; cada paso solo si el anterior lo justifica.";
        boolean url = t.kind() == Kind.QUERY || t.kind() == Kind.FORM;
        String v = t.value();
        f.vars.put("valor", url ? enc(v) : v);
        f.vars.put("valor_comilla", url ? enc(v + "'") : v + "'");
        f.vars.put("valor_dos_comillas", url ? enc(v + "''") : v + "''");
        f.vars.put("valor_concat", url ? enc(v + "'||'") : v + "'||'");
        String tpl = templatize(r, t, "valor");
        f.steps.add(step("Línea base", tpl));
        Flow.Step q1 = step("Comilla simple", tpl.replace("{{valor}}", "{{valor_comilla}}"));
        q1.checks.add(new Flow.Check(BODY_MATCH, SQL_ERRORS, Verdict.FALLA, "Error de base de datos expuesto en la respuesta"));
        q1.checks.add(new Flow.Check(STATUS_IN, "500-599", Verdict.REVISAR, "Una comilla simple provoca un error 5xx"));
        f.steps.add(q1);
        Flow.Step q2 = step("Dos comillas (se recupera)", tpl.replace("{{valor}}", "{{valor_dos_comillas}}"));
        q2.onlyIf = new Flow.Check(STATUS_DIFFERENT_FROM, "1", Verdict.INFO, "");
        q2.checks.add(new Flow.Check(STATUS_SAME_AS, "1", Verdict.FALLA, "La comilla impar rompe y la par se recupera: comportamiento consistente con inyección SQL"));
        f.steps.add(q2);
        Flow.Step q3 = step("Concatenación de cadenas ('||')", tpl.replace("{{valor}}", "{{valor_concat}}"));
        q3.onlyIf = new Flow.Check(STATUS_SAME_AS, "1", Verdict.INFO, "");
        q3.checks.add(new Flow.Check(ACCEPTED_SAME_AS, "1", Verdict.FALLA, "La concatenación SQL ('||') se evalúa y devuelve la misma respuesta"));
        f.steps.add(q3);
        return f;
    }

    static Flow stability(HttpRequest r) {
        Flow f = base(r, "Línea base y repetición", "El mismo request debería responder igual (base para comparar).");
        String tpl = FlowRunner.template(r);
        f.steps.add(step("Línea base", tpl));
        Flow.Step s2 = step("Repetición", tpl);
        s2.checks.add(new Flow.Check(STATUS_DIFFERENT_FROM, "1", Verdict.REVISAR, "La respuesta cambió al repetir el mismo request (inestable o con estado)"));
        f.steps.add(s2);
        return f;
    }

    // ======================================================================
    // Utilidades
    // ======================================================================

    private static Flow base(HttpRequest r, String name, String hypothesis) {
        Flow f = new Flow();
        f.name = name + " — " + r.method() + " " + pathOnly(r.path());
        f.hypothesis = hypothesis;
        f.host = r.httpService().host();
        f.port = r.httpService().port();
        f.https = r.httpService().secure();
        return f;
    }

    private static Flow.Step step(String name, String tpl) { return new Flow.Step(name, tpl); }

    private static Flow.Step replay(String name, Flow.WireMutation m) {
        Flow.Step s = new Flow.Step(name, "");
        s.fromStep = 1;
        s.mutation = m;
        return s;
    }

    static boolean isId(Target t) {
        if (t.kind() == Kind.PATH) return true;
        String v = t.value();
        return ID_NAME.matcher(t.name()).find() && !AMOUNT_NAME.matcher(t.name()).find()
                && (v.matches("\\d{1,19}") || UUID.matcher(v).matches() || v.matches("[A-Za-z0-9_-]{4,40}"));
    }

    static boolean isAmount(Target t) {
        return t.kind() != Kind.PATH && AMOUNT_NAME.matcher(t.name()).find() && t.value().matches("-?\\d+(\\.\\d+)?");
    }

    /** Valores del request: campos JSON, query, form y segmentos de ruta con IDs. */
    static List<Target> targets(HttpRequest r) {
        List<Target> out = new ArrayList<>();
        String path = r.path();
        int q = path.indexOf('?');
        String[] segs = (q < 0 ? path : path.substring(0, q)).split("/");
        for (int i = 0; i < segs.length; i++)
            if (segs[i].matches("\\d{1,19}") || UUID.matcher(segs[i]).matches()) out.add(new Target(Kind.PATH, segs[i], null, i, segs[i], false));
        if (q >= 0) for (String kv : path.substring(q + 1).split("&")) {
            int eq = kv.indexOf('=');
            if (eq > 0) out.add(new Target(Kind.QUERY, dec(kv.substring(0, eq)), null, -1, dec(kv.substring(eq + 1)), false));
        }
        String body = r.bodyToString();
        if (body != null && !body.isBlank()) {
            if (Json.looksLikeJson(body)) {
                try {
                    Object root = Json.parse(body);
                    List<List<Object>> leaves = new ArrayList<>();
                    Json.leafPaths(root, new ArrayList<>(), leaves);
                    for (List<Object> p : leaves) {
                        Object v = Json.get(root, p);
                        if (v == null || v instanceof Boolean) continue;
                        out.add(new Target(Kind.JSON, Json.leafName(p), p, -1, v instanceof Json.Num n ? n.raw() : String.valueOf(v), v instanceof String));
                    }
                } catch (Exception ignored) { }
            } else if (body.contains("=")) for (String kv : body.split("&")) {
                int eq = kv.indexOf('=');
                if (eq > 0) out.add(new Target(Kind.FORM, dec(kv.substring(0, eq)), null, -1, dec(kv.substring(eq + 1)), false));
            }
        }
        return out;
    }

    /** Plantilla del request con el valor del objetivo reemplazado por {{var}}. */
    static String templatize(HttpRequest r, Target t, String var) {
        String marker = "ASWVAR" + var.replaceAll("[^A-Za-z0-9]", "") + "X";
        HttpRequest m = r;
        switch (t.kind()) {
            case JSON -> m = r.withBody(Json.write(Json.with(Json.parse(r.bodyToString()), t.jsonPath(), marker)));
            case QUERY -> m = r.withPath(replaceKv(r.path(), t.name(), marker, true));
            case FORM -> m = r.withBody(replaceKv(r.bodyToString(), t.name(), marker, false));
            case PATH -> {
                int q = r.path().indexOf('?');
                String p = q < 0 ? r.path() : r.path().substring(0, q);
                String[] segs = p.split("/", -1);
                segs[t.segment()] = marker;
                m = r.withPath(String.join("/", segs) + (q < 0 ? "" : r.path().substring(q)));
            }
        }
        String tpl = FlowRunner.template(m);
        if (t.kind() == Kind.JSON && !t.jsonString()) tpl = tpl.replace("\"" + marker + "\"", "{{" + var + "}}");
        return tpl.replace(marker, "{{" + var + "}}");
    }

    private static String replaceKv(String s, String name, String marker, boolean query) {
        int q = query ? s.indexOf('?') : -1;
        String head = query ? s.substring(0, q + 1) : "";
        String qs = query ? s.substring(q + 1) : s;
        List<String> parts = new ArrayList<>();
        boolean done = false;
        for (String kv : qs.split("&")) {
            int eq = kv.indexOf('=');
            if (!done && eq > 0 && dec(kv.substring(0, eq)).equals(name)) { parts.add(kv.substring(0, eq) + "=" + marker); done = true; }
            else parts.add(kv);
        }
        return head + String.join("&", parts);
    }

    static boolean hasAuth(HttpRequest r) {
        return r.headerValue("Authorization") != null || r.headerValue("Cookie") != null;
    }

    private static String authValue(HttpRequest r) {
        String a = r.headerValue("Authorization");
        if (a == null) return null;
        int sp = a.indexOf(' ');
        return sp > 0 ? a.substring(sp + 1).trim() : a.trim();
    }

    static String stripAuth(String tpl) {
        StringBuilder b = new StringBuilder();
        int sep = tpl.indexOf("\n\n");
        String head = sep < 0 ? tpl : tpl.substring(0, sep);
        for (String line : head.split("\n")) {
            String l = line.toLowerCase(Locale.ROOT);
            if (l.startsWith("authorization:") || l.startsWith("cookie:")) continue;
            b.append(line).append('\n');
        }
        return b + (sep < 0 ? "" : tpl.substring(sep + 1));
    }

    private static String replaceAuth(String tpl, String token) {
        StringBuilder b = new StringBuilder();
        for (String line : tpl.split("\n", -1)) {
            if (line.toLowerCase(Locale.ROOT).startsWith("authorization:")) {
                String v = line.substring(line.indexOf(':') + 1).trim();
                int sp = v.indexOf(' ');
                b.append("Authorization: ").append(sp > 0 ? v.substring(0, sp + 1) : "").append(token).append('\n');
            } else b.append(line).append('\n');
        }
        return b.substring(0, b.length() - 1);
    }

    static String alterToken(String t) {
        int dot = t.lastIndexOf('.');
        if (dot > 0 && dot < t.length() - 4) { // JWT: se altera la firma
            String sig = t.substring(dot + 1);
            char c = sig.charAt(sig.length() / 2);
            return t.substring(0, dot + 1) + sig.substring(0, sig.length() / 2) + (c == 'A' ? 'B' : 'A') + sig.substring(sig.length() / 2 + 1);
        }
        return t.length() > 2 ? t.substring(0, t.length() - 2) + (t.endsWith("A") ? "B" : "A") + t.charAt(t.length() - 1) : t + "x";
    }

    static String noneJwt(String t) {
        String[] p = t.split("\\.");
        if (p.length != 3 || !p[0].startsWith("eyJ")) return null;
        String h = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        return h + "." + p[1] + ".";
    }

    static String otherId(String v) {
        if (v.matches("\\d{1,18}")) {
            long n = Long.parseLong(v);
            String o = String.valueOf(n > 1 ? n - 1 : n + 1);
            // Mantener el ancho (cuentas con ceros a la izquierda)
            while (o.length() < v.length()) o = "0" + o;
            return o;
        }
        if (UUID.matcher(v).matches()) return java.util.UUID.randomUUID().toString();
        char last = v.charAt(v.length() - 1);
        char repl = Character.isDigit(last) ? (last == '9' ? '8' : (char) (last + 1)) : Character.isUpperCase(last) ? (last == 'Z' ? 'Y' : (char) (last + 1)) : (last == 'z' ? 'y' : (char) (last + 1));
        return v.substring(0, v.length() - 1) + repl;
    }

    private static String pathOnly(String p) {
        int q = p.indexOf('?');
        return q < 0 ? p : p.substring(0, q);
    }

    private static String dec(String s) {
        try { return URLDecoder.decode(s, StandardCharsets.UTF_8); } catch (Exception e) { return s; }
    }

    private static String enc(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }
}
