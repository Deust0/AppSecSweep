package com.blackcore.appsecsweep.core.flow;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.blackcore.appsecsweep.core.Analysis;
import com.blackcore.appsecsweep.core.Environment;
import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.core.Transport;
import com.blackcore.appsecsweep.crypto.B64;
import com.blackcore.appsecsweep.crypto.Hybrid;
import com.blackcore.appsecsweep.crypto.Jwe;
import com.blackcore.appsecsweep.util.Json;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Ejecuta un flujo paso a paso: sustituye variables, cifra con el perfil del ambiente (si aplica), envía,
 * descifra la respuesta, extrae variables y evalúa las condiciones de cada paso.
 */
public final class FlowRunner {

    /** Envía un request ya en formato de cable. */
    public interface Sender { HttpRequestResponse send(HttpRequest wire); }

    public record StepRun(int index, String name, boolean skipped, HttpRequest wire, HttpRequestResponse rr, int status, int length,
                          long ms, String plainRequest, String plainResponse, Map<String, String> vars, List<String> notes,
                          Result.Verdict verdict, String reason, String log) {}

    public record Run(Flow flow, List<StepRun> steps, Result.Verdict verdict, String summary, Map<String, String> vars) {}

    private static final Pattern VAR = Pattern.compile("\\{\\{\\s*([A-Za-z0-9_.\\-]+)\\s*}}|\\$VAR:([A-Za-z0-9_.\\-]+)\\$");
    private static final Pattern JWE = Pattern.compile("eyJ[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]*\\.[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+");

    private final Sender sender;
    private final Function<HttpRequest, Environment> envFor;

    /** Transporte por ambiente: por defecto uno nuevo; en una corrida, el de la corrida (mismo modo de x-key/x-iv). */
    private Function<Environment, Transport> transports = e -> new Transport(e).verbose(true);

    public FlowRunner(Sender sender, Function<HttpRequest, Environment> envFor) {
        this.sender = sender;
        this.envFor = envFor;
    }

    public FlowRunner transports(Function<Environment, Transport> t) { transports = t; return this; }

    /** Ejecuta el flujo completo (o hasta el paso {@code upTo}, 1..N; 0 = todos). */
    public Run run(Flow f, int upTo, BooleanSupplier cancelled) {
        Map<String, String> vars = new LinkedHashMap<>(f.vars);
        List<StepRun> out = new ArrayList<>();
        List<Hybrid.Session> sessions = new ArrayList<>();
        int last = upTo <= 0 ? f.steps.size() : Math.min(upTo, f.steps.size());
        for (int i = 0; i < last; i++) {
            if (cancelled != null && cancelled.getAsBoolean()) break;
            Flow.Step s = f.steps.get(i);
            if (!s.enabled || (s.onlyIf != null && !out.isEmpty() && !holds(s.onlyIf, out.get(out.size() - 1), out))) {
                out.add(new StepRun(i + 1, s.name, true, null, null, 0, 0, 0, null, null, Map.copyOf(vars), List.of(),
                        Result.Verdict.INFO, !s.enabled ? "Paso desactivado" : "Omitido: no se cumplió la condición previa (" + s.onlyIf + ")", ""));
                sessions.add(null);
                continue;
            }
            StepRun r = step(f, i, s, vars, out, sessions);
            if (r.name().contains("{{")) r = withName(r, substitute(r.name(), vars, null));
            out.add(r);
            vars.put("paso" + (i + 1) + ".status", String.valueOf(r.status()));
            vars.put("paso" + (i + 1) + ".length", String.valueOf(r.length()));
            vars.put("paso" + (i + 1) + ".body", r.plainResponse() == null ? "" : r.plainResponse());
        }
        Result.Verdict worst = Result.Verdict.INFO;
        for (StepRun r : out) if (!r.skipped() && r.verdict().severity > worst.severity) worst = r.verdict();
        StringBuilder sum = new StringBuilder();
        for (StepRun r : out) if (!r.skipped() && (r.verdict() == Result.Verdict.FALLA || r.verdict() == Result.Verdict.REVISAR))
            sum.append("Paso ").append(r.index()).append(" (").append(r.name()).append("): ").append(r.reason()).append(". ");
        if (sum.length() == 0) sum.append(worst == Result.Verdict.CONTROL_OK ? "Ninguna condición de vulnerabilidad se cumplió." : "Flujo ejecutado sin hallazgos.");
        return new Run(f, out, worst, sum.toString().trim(), vars);
    }

    private StepRun step(Flow f, int i, Flow.Step s, Map<String, String> vars, List<StepRun> prev, List<Hybrid.Session> sessions) {
        List<String> notes = new ArrayList<>();
        StringBuilder log = new StringBuilder();
        HttpRequest wire;
        HttpRequest logical = null;
        Hybrid.Session session = null;
        Environment env = null;
        Transport tr = null;
        try {
            if (s.fromStep > 0 && s.fromStep <= prev.size() && prev.get(s.fromStep - 1).wire() != null) {
                StepRun src = prev.get(s.fromStep - 1);
                env = envFor.apply(src.wire());
                tr = env == null ? null : transports.apply(env);
                session = sessions.get(s.fromStep - 1);
                wire = mutate(src.wire(), s.mutation, env, session, notes);
            } else {
                logical = build(f, substitute(s.request, vars, notes));
                env = s.encrypt ? envFor.apply(logical) : null;
                tr = env != null && env.hasCrypto() ? transports.apply(env) : null;
                if (tr != null) {
                    Transport.Wire w = tr.seal(logical);
                    wire = w.request();
                    session = w.session();
                    if (tr.lastLog() != null) log.append(tr.lastLog().text());
                } else wire = logical;
            }
        } catch (Exception e) {
            sessions.add(null);
            return new StepRun(i + 1, s.name, false, null, null, 0, 0, 0, null, null, Map.copyOf(vars), notes,
                    Result.Verdict.ERROR_ENVIO, "No se pudo armar/cifrar el request: " + e.getMessage(), log.toString());
        }
        sessions.add(session);
        long t0 = System.nanoTime();
        HttpRequestResponse rr;
        try {
            rr = sender.send(wire);
        } catch (Exception e) {
            return new StepRun(i + 1, s.name, false, wire, null, 0, 0, 0, plain(tr, logical), null, Map.copyOf(vars), notes,
                    Result.Verdict.ERROR_ENVIO, "Error de envío: " + e.getMessage(), log.toString());
        }
        long ms = (System.nanoTime() - t0) / 1_000_000;
        HttpResponse resp = rr == null ? null : rr.response();
        if (resp == null)
            return new StepRun(i + 1, s.name, false, wire, rr, 0, 0, ms, plain(tr, logical), null, Map.copyOf(vars), notes,
                    Result.Verdict.ERROR_ENVIO, "Sin respuesta (timeout o conexión rechazada)", log.toString());
        String body = resp.bodyToString();
        String plainResp = null;
        if (tr != null) {
            Map<String, String> h = new HashMap<>();
            for (HttpHeader x : resp.headers()) h.put(x.name().toLowerCase(Locale.ROOT), x.value());
            plainResp = tr.plainResponse(body, h, session);
            if (tr.lastLog() != null && plainResp != null) log.append(tr.lastLog().text());
        }
        String analysis = plainResp != null && !plainResp.startsWith("[No se pudo") ? plainResp : body;
        int status = resp.statusCode();
        // Extractores
        for (Flow.Extractor e : s.extract) {
            String v = extract(e, status, analysis, resp);
            if (v != null) { vars.put(e.var, v); notes.add("{{" + e.var + "}} = " + clip(v, 80)); }
            else notes.add("⚠ No se extrajo {{" + e.var + "}} (" + e.source + " " + e.expr + ")");
        }
        StepRun tmp = new StepRun(i + 1, s.name, false, wire, rr, status, analysis.length(), ms, plain(tr, logical), plainResp,
                Map.copyOf(vars), notes, Result.Verdict.INFO, "", log.toString());
        // Condiciones
        Result.Verdict worst = null;
        List<String> reasons = new ArrayList<>();
        for (Flow.Check c : s.checks) {
            if (holds(c, tmp, prev)) {
                reasons.add(c.message.isBlank() ? c.toString() : c.message);
                if (worst == null || c.verdict.severity > worst.severity) worst = c.verdict;
            }
        }
        boolean onlyInfo = s.checks.stream().allMatch(c -> c.verdict == Result.Verdict.INFO);
        Result.Verdict v = worst != null ? worst : onlyInfo ? Result.Verdict.INFO : Result.Verdict.CONTROL_OK;
        String reason = reasons.isEmpty()
                ? (onlyInfo ? "HTTP " + status + " (paso de referencia)" : "HTTP " + status + ": ninguna condición de vulnerabilidad se cumplió")
                : "HTTP " + status + ": " + String.join("; ", reasons);
        return new StepRun(i + 1, s.name, false, wire, rr, status, analysis.length(), ms, plain(tr, logical), plainResp,
                Map.copyOf(vars), notes, v, reason, log.toString());
    }

    private static StepRun withName(StepRun r, String n) {
        return new StepRun(r.index(), n, r.skipped(), r.wire(), r.rr(), r.status(), r.length(), r.ms(), r.plainRequest(), r.plainResponse(),
                r.vars(), r.notes(), r.verdict(), r.reason(), r.log());
    }

    private static String plain(Transport tr, HttpRequest logical) {
        if (logical == null) return null;
        return tr == null ? null : tr.plainView(logical);
    }

    // ---------- Condiciones ----------

    static boolean holds(Flow.Check c0, StepRun r, List<StepRun> prev) {
        Flow.Check c = c0;
        if (c0.arg != null && (c0.arg.contains("{{") || c0.arg.contains("$VAR:")))
            c = new Flow.Check(c0.kind, substitute(c0.arg, r.vars(), null), c0.verdict, c0.message);
        String body = r.plainResponse() != null && !r.plainResponse().startsWith("[No se pudo") ? r.plainResponse()
                : r.rr() != null && r.rr().response() != null ? r.rr().response().bodyToString() : "";
        int st = r.status();
        return switch (c.kind) {
            case STATUS_IN -> inRanges(st, c.arg);
            case ACCEPTED -> st >= 200 && st < 300;
            case REJECTED -> st >= 300 && st < 500;
            case BODY_MATCH -> find(c.arg, body);
            case BODY_NOT_MATCH -> !find(c.arg, body);
            case ACCEPTED_SAME_AS -> st >= 200 && st < 300 && ref(prev, c.arg) != null && same(r, ref(prev, c.arg));
            case ACCEPTED_DIFFERENT_FROM -> st >= 200 && st < 300 && ref(prev, c.arg) != null && !same(r, ref(prev, c.arg));
            case STATUS_SAME_AS -> ref(prev, c.arg) != null && st == ref(prev, c.arg).status();
            case STATUS_DIFFERENT_FROM -> ref(prev, c.arg) != null && st != ref(prev, c.arg).status();
        };
    }

    private static StepRun ref(List<StepRun> prev, String arg) {
        try {
            int n = Integer.parseInt(arg.trim());
            return n >= 1 && n <= prev.size() && !prev.get(n - 1).skipped() ? prev.get(n - 1) : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Misma respuesta: mismo status y misma firma del cuerpo (sin números, fechas, UUID ni tokens). */
    static boolean same(StepRun a, StepRun b) {
        return a.status() == b.status() && Analysis.signature(a.status(), bodyOf(a)).equals(Analysis.signature(b.status(), bodyOf(b)));
    }

    private static String bodyOf(StepRun r) {
        if (r.plainResponse() != null) return r.plainResponse();
        return r.rr() != null && r.rr().response() != null ? r.rr().response().bodyToString() : "";
    }

    static boolean inRanges(int st, String spec) {
        for (String part : spec.split(",")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            int dash = p.indexOf('-');
            try {
                if (dash > 0) { if (st >= Integer.parseInt(p.substring(0, dash).trim()) && st <= Integer.parseInt(p.substring(dash + 1).trim())) return true; }
                else if (p.toLowerCase(Locale.ROOT).endsWith("xx")) { if (st / 100 == Integer.parseInt(p.substring(0, 1))) return true; }
                else if (st == Integer.parseInt(p)) return true;
            } catch (NumberFormatException ignored) { }
        }
        return false;
    }

    private static boolean find(String regex, String body) {
        try { return Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.DOTALL).matcher(body).find(); } catch (Exception e) { return false; }
    }

    // ---------- Variables y extractores ----------

    /** Sustituye {{var}} y $VAR:var$; anota las variables que no existen. */
    public static String substitute(String text, Map<String, String> vars, List<String> notes) {
        Matcher m = VAR.matcher(text);
        StringBuilder b = new StringBuilder();
        while (m.find()) {
            String name = m.group(1) != null ? m.group(1) : m.group(2);
            String v = vars.get(name);
            if (v == null) { if (notes != null) notes.add("⚠ Variable sin valor: {{" + name + "}}"); v = m.group(); }
            m.appendReplacement(b, Matcher.quoteReplacement(v));
        }
        m.appendTail(b);
        return b.toString();
    }

    static String extract(Flow.Extractor e, int status, String body, HttpResponse resp) {
        switch (e.source.toUpperCase(Locale.ROOT)) {
            case "STATUS": return String.valueOf(status);
            case "LENGTH": return String.valueOf(body.length());
            case "HEADER": return resp.headerValue(e.expr);
            default: {
                String x = e.expr.trim();
                if (x.startsWith("$")) return jsonPath(body, x);
                try {
                    Matcher m = Pattern.compile(x, Pattern.DOTALL).matcher(body);
                    if (!m.find()) return null;
                    return m.groupCount() >= 1 ? m.group(1) : m.group();
                } catch (Exception ex) {
                    return null;
                }
            }
        }
    }

    /** JSON path simple: $.a.b[0].c */
    static String jsonPath(String body, String path) {
        try {
            Object cur = Json.parse(body.trim());
            String p = path.startsWith("$") ? path.substring(1) : path;
            Matcher m = Pattern.compile("\\.([^.\\[]+)|\\[(\\d+)]").matcher(p);
            while (m.find()) {
                if (m.group(1) != null) cur = cur instanceof Map<?, ?> mm ? mm.get(m.group(1)) : null;
                else cur = cur instanceof List<?> l && Integer.parseInt(m.group(2)) < l.size() ? l.get(Integer.parseInt(m.group(2))) : null;
                if (cur == null) return null;
            }
            if (cur instanceof Json.Num n) return n.raw();
            return cur instanceof Map || cur instanceof List ? Json.write(cur) : String.valueOf(cur);
        } catch (Exception e) {
            return null;
        }
    }

    // ---------- Requests ----------

    /** Arma el request del paso desde la plantilla (texto HTTP con \n) y actualiza Content-Length. */
    public static HttpRequest build(Flow f, String text) {
        String t = text.replace("\r\n", "\n");
        int sep = t.indexOf("\n\n");
        String head = sep < 0 ? t.stripTrailing() : t.substring(0, sep);
        String body = sep < 0 ? "" : t.substring(sep + 2);
        StringBuilder h = new StringBuilder();
        for (String line : head.split("\n")) {
            String low = line.toLowerCase(Locale.ROOT);
            if (low.startsWith("content-length:") || low.startsWith("x-asw-flujo:")) continue; // sin recursión
            h.append(line).append("\r\n");
        }
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        if (b.length > 0 || head.matches("(?s)^(POST|PUT|PATCH|DELETE) .*")) h.append("Content-Length: ").append(b.length).append("\r\n");
        h.append("\r\n");
        byte[] hb = h.toString().getBytes(StandardCharsets.UTF_8);
        byte[] all = Arrays.copyOf(hb, hb.length + b.length);
        System.arraycopy(b, 0, all, hb.length, b.length);
        return HttpRequest.httpRequest(HttpService.httpService(f.host, f.port, f.https), ByteArray.byteArray(all));
    }

    /** Texto de un request para usarlo como plantilla (\n como fin de línea, sin Content-Length). */
    public static String template(HttpRequest r) {
        String raw = new String(r.toByteArray().getBytes(), StandardCharsets.UTF_8).replace("\r\n", "\n");
        StringBuilder b = new StringBuilder();
        int sep = raw.indexOf("\n\n");
        String head = sep < 0 ? raw : raw.substring(0, sep);
        for (String line : head.split("\n")) if (!line.toLowerCase(Locale.ROOT).startsWith("content-length:")) b.append(line).append('\n');
        b.append('\n');
        if (sep >= 0) b.append(raw.substring(sep + 2));
        return b.toString();
    }

    /** Alteraciones del cable de un paso anterior (pruebas del gatekeeper). */
    static HttpRequest mutate(HttpRequest w, Flow.WireMutation m, Environment env, Hybrid.Session s, List<String> notes) throws Exception {
        Hybrid.Config c = env != null && env.hasHybrid() ? env.hybrid : null;
        switch (m) {
            case NONE, REPLAY -> { notes.add("Reenvío exacto del cable (mismos x-key, x-iv y cifrado)"); return w; }
            case JWE_TAG -> {
                notes.add("Tag de los JWE alterado (1 byte)");
                return replaceJwe(w, jwe -> {
                    String[] p = jwe.split("\\.", -1);
                    byte[] t = B64.dec(p[4]);
                    t[t.length / 2] ^= 1;
                    return p[0] + "." + p[1] + "." + p[2] + "." + p[3] + "." + B64.url(t);
                });
            }
            case JWE_IV_MISMATCH -> {
                if (s == null) throw new IllegalStateException("No se conoce la llave del paso de origen");
                byte[] iv = new byte[12];
                new SecureRandom().nextBytes(iv);
                notes.add("JWE recifrados con un IV distinto al de x-iv");
                return replaceJwe(w, jwe -> {
                    try { return Jwe.encryptDir(Jwe.decryptDir(jwe, s.key(), null, null), s.key(), iv, null); } catch (Exception e) { return jwe; }
                });
            }
            case XIV_ALTERED -> {
                if (c == null) throw new IllegalStateException("Sin perfil híbrido");
                String v = c.carrier == Hybrid.Carrier.HEADER ? w.headerValue(c.ivName) : null;
                if (v == null) throw new IllegalStateException("El cable no trae " + c.ivName);
                byte[] b = B64.dec(v);
                b[0] ^= 1;
                notes.add(c.ivName + " alterado (1 byte)");
                return w.withHeader(c.ivName, Hybrid.encode(b, c.encoding));
            }
            case NO_XKEY -> {
                if (c == null) throw new IllegalStateException("Sin perfil híbrido");
                notes.add("Sin " + c.keyName);
                return w.withRemovedHeader(c.keyName);
            }
        }
        return w;
    }

    private static HttpRequest replaceJwe(HttpRequest w, java.util.function.UnaryOperator<String> op) {
        Matcher pm = JWE.matcher(w.path());
        StringBuilder p = new StringBuilder();
        while (pm.find()) pm.appendReplacement(p, Matcher.quoteReplacement(op.apply(pm.group())));
        pm.appendTail(p);
        String body = w.bodyToString();
        HttpRequest r = w.withPath(p.toString());
        if (body != null && !body.isEmpty()) {
            Matcher bm = JWE.matcher(body);
            StringBuilder b = new StringBuilder();
            while (bm.find()) bm.appendReplacement(b, Matcher.quoteReplacement(op.apply(bm.group())));
            bm.appendTail(b);
            r = r.withBody(b.toString());
        }
        return r;
    }

    static String clip(String s, int n) { s = s.replace("\n", " "); return s.length() > n ? s.substring(0, n) + "…" : s; }
}
