package com.blackcore.appsecsweep.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.blackcore.appsecsweep.crypto.Jwe;
import com.blackcore.appsecsweep.modules.*;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/** Orquesta cada corrida: ambiente → línea base → tecnología → pruebas en paralelo → métricas. */
public final class Engine {

    /** Lo que el motor necesita de la interfaz. */
    public interface Sink {
        void add(Result r);
        void runStarted(int run, String endpoint, int total);
        void runFinished(int run, String metrics);
        /** Pide al usuario el texto plano de un cuerpo cifrado que no se pudo descifrar (null = cancelar). */
        String askPlaintext(String endpoint, String captured);
        /**
         * Modo "x-key/x-iv del request capturado" sin la llave privada del gatekeeper: pide la llave AES de ese request
         * (Base64). null = usar x-key/x-iv aleatorios.
         */
        default String askAesKey(String endpoint, String keyName, String ivName) { return null; }
        /** Flujo generado automáticamente en una corrida (se agrega a la pestaña Flujos). */
        default void flowGenerated(com.blackcore.appsecsweep.core.flow.Flow f) { }
    }

    private final MontoyaApi api;
    private final Sink sink;
    private final AtomicInteger runCounter = new AtomicInteger();
    private final AtomicInteger idCounter = new AtomicInteger();
    private final AtomicBoolean cancelled = new AtomicBoolean();
    private volatile ExecutorService pool;

    public Engine(MontoyaApi api, Sink sink) {
        this.api = api;
        this.sink = sink;
    }

    public void cancel() {
        cancelled.set(true);
        ExecutorService p = pool;
        if (p != null) p.shutdownNow();
        api.logging().logToOutput("[AppSec Sweep] Corrida detenida por el usuario.");
    }

    /** Request a probar y, opcionalmente, el rango de bytes seleccionado en el editor (punto de inserción). */
    public record Target(HttpRequest request, int[] selection) {}

    /** Las corridas se encolan y se ejecutan una a la vez (evita ráfagas simultáneas contra el mismo objetivo). */
    private final ExecutorService runner = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "appsec-sweep-runner");
        t.setDaemon(true);
        return t;
    });

    public void runAll(List<Target> targets, Profile p) {
        cancelled.set(false);
        runner.submit(() -> {
            cancelled.set(false);
            Set<String> discoveryDone = ConcurrentHashMap.newKeySet();
            for (Target r : targets) {
                if (cancelled.get()) break;
                try { run(r.request(), r.selection(), p, discoveryDone); }
                catch (Throwable e) { api.logging().logToError("[AppSec Sweep] Error en la corrida: " + e.getClass().getSimpleName() + ": " + e.getMessage()); }
            }
        });
    }

    /** Reinicia los contadores al cargar el historial persistido. */
    public void restoreCounters(int maxId, int maxRun) {
        idCounter.set(Math.max(idCounter.get(), maxId));
        runCounter.set(Math.max(runCounter.get(), maxRun));
    }

    public void shutdown() {
        cancel();
        runner.shutdownNow();
    }

    private void run(HttpRequest captured, int[] selection, Profile p, Set<String> discoveryDone) throws InterruptedException {
        int run = runCounter.incrementAndGet();
        String host = captured.httpService().host();
        String path = pathOnly(captured.path());
        String endpoint = captured.method() + " " + host + path;
        long start = System.currentTimeMillis();
        TestCase baseCase = new TestCase(Profile.M_BASELINE, "REQUEST", "-", "(original)", captured, TestCase.Expect.ACCEPT, "Request original");

        // 0) Scope
        if (p.onlyInScope && !api.scope().isInScope(captured.url())) {
            sink.add(row(run, endpoint, host, "-", "-", baseCase, null, 0, 0, 0, Result.Verdict.ERROR_ENVIO,
                    "Fuera del scope de Burp: agrega el host en Target → Scope o desactiva 'Solo en scope'", p));
            return;
        }

        // 1) Ambiente y texto plano
        Environment env = p.environmentFor(host, path);
        Transport tr = new Transport(env).sessionMode(p.sessionOverride);
        String envName = env == null ? "-" : env.name;
        HttpRequest logical = captured;
        if (tr.paramsMode()) {
            // Parámetros como JWE: descifrar cada parámetro en su lugar o pedir los valores en claro
            HttpRequest l = tr.unwrapParams(captured);
            if (l == null && tr.looksEncrypted(captured)) {
                String vals = sink.askPlaintext(endpoint, "Valores en claro de los parámetros cifrados (" + String.join(", ", tr.detectedParams())
                        + "), como a=1&b=2 o JSON {\"a\":\"1\"}:\n" + captured.path() + "\n" + (captured.bodyToString() == null ? "" : captured.bodyToString()));
                if (vals == null) {
                    sink.add(row(run, endpoint, host, "-", envName, baseCase, null, 0, 0, 0, Result.Verdict.ERROR_ENVIO,
                            "Corrida cancelada: no se pudieron descifrar los parámetros y no se ingresaron en claro", p));
                    return;
                }
                l = tr.withPlainParams(captured, vals);
            }
            logical = tr.logicalFrom(l == null ? captured : l, null);
        } else if (tr.active()) {
            String body = captured.bodyToString();
            String plain = tr.unwrap(captured);
            if (plain == null) {
                if (tr.looksEncrypted(captured)) {
                    plain = sink.askPlaintext(endpoint, body == null || body.isBlank() ? captured.path() : body);
                    if (plain == null) {
                        sink.add(row(run, endpoint, host, "-", envName, baseCase, null, 0, 0, 0, Result.Verdict.ERROR_ENVIO,
                                "Corrida cancelada: no se pudo descifrar el request y no se ingresó el texto plano", p));
                        return;
                    }
                } else plain = body; // ya estaba en texto plano (capturado antes del cifrado)
            }
            logical = tr.logicalFrom(captured, plain);
        }

        // 1a) x-key/x-iv: los del request capturado (línea base) o aleatorios por request
        if (tr.hybrid()) {
            com.blackcore.appsecsweep.crypto.Hybrid.Config hc = env.hybrid;
            if (tr.capturedKeys() && !tr.hasFixedSession()) {
                if (tr.keyOf(captured) == null || tr.ivOf(captured) == null) {
                    api.logging().logToOutput("[AppSec Sweep] " + endpoint + ": el request capturado no trae " + hc.keyName + "/" + hc.ivName
                            + "; se usarán valores aleatorios por request");
                } else {
                    String k = sink.askAesKey(endpoint, hc.keyName, hc.ivName);
                    if (k != null && !k.isBlank()) {
                        try {
                            tr.adoptCaptured(captured, k.trim());
                        } catch (Exception e) {
                            api.logging().logToError("[AppSec Sweep] Llave AES no válida para " + hc.keyName + " capturado: " + e.getMessage()
                                    + " · se usarán valores aleatorios");
                        }
                    }
                }
            }
            api.logging().logToOutput("[AppSec Sweep] " + endpoint + ": " + hc.keyName + "/" + hc.ivName + " = "
                    + (tr.hasFixedSession() ? "los del request capturado (línea base), en todas las pruebas" : "aleatorios por request"));
        }

        // 1b) Puntos de inserción marcados (§…§ o selección)
        Markers markers = Markers.extract(logical, tr.active() ? null : selection);
        logical = markers.clean;
        if (!markers.isEmpty())
            api.logging().logToOutput("[AppSec Sweep] " + markers.points.size() + " punto(s) marcado(s): el fuzzing de valores se limita a ellos.");

        // 2) Línea base
        Sent base;
        try {
            base = send(tr, logical, null);
        } catch (Exception e) {
            sink.add(row(run, endpoint, host, "-", envName, baseCase, null, 0, 0, 0, Result.Verdict.ERROR_ENVIO,
                    "No se pudo preparar la línea base: " + e.getMessage(), p));
            return;
        }
        if (base.resp == null) {
            sink.add(row(run, endpoint, host, "-", envName, baseCase, base.rr, 0, 0, base.ms, Result.Verdict.ERROR_ENVIO,
                    "La línea base no obtuvo respuesta: se cancela la corrida", p));
            return;
        }
        Map<String, String> baseHeaders = headers(base.resp);
        Map<String, String> techs = new LinkedHashMap<>();
        TechFingerprint.detect(baseHeaders, base.analysisBody(), techs);

        // 3) Calibración de descubrimiento (soft-404 por prefijo)
        Map<String, Classifier.Baseline> soft404 = new LinkedHashMap<>();
        if (p.modules.contains(Profile.M_DISCOVERY)) {
            for (String prefix : Discovery.prefixes(captured.path(), p.discoveryPrefixDepth)) {
                if (!discoveryDone.add(host + prefix)) continue;
                try {
                    HttpRequest nf = tr.withEnvHeaders(Discovery.soft404Request(logical, prefix));
                    HttpRequestResponse rr = api.http().sendRequest(nf);
                    if (rr.response() != null) {
                        HttpResponse r = rr.response();
                        soft404.put(prefix, new Classifier.Baseline(r.statusCode(), r.body().length(), r.bodyToString().toLowerCase(Locale.ROOT)));
                        TechFingerprint.detect(headers(r), r.bodyToString(), techs);
                    }
                } catch (Exception e) {
                    api.logging().logToError("[AppSec Sweep] Calibración de " + prefix + ": " + e.getMessage());
                }
            }
        }

        Profile.Mode mode = p.mode != Profile.Mode.AUTO ? p.mode : detectMode(captured, baseHeaders, techs.keySet());
        String modeLabel = mode.label + (p.mode == Profile.Mode.AUTO ? " (auto)" : "");
        Classifier.Baseline baseline = new Classifier.Baseline(base.resp.statusCode(), base.length(),
                base.analysisBody().toLowerCase(Locale.ROOT));

        Result baseRow = row(run, endpoint, host, modeLabel, envName, baseCase, base.rr, baseline.status(), baseline.length(),
                base.ms, Result.Verdict.BASE, "Respuesta de referencia" + (tr.active() ? " (" + env.schemeLabel()
                        + (tr.hybrid() ? (tr.hasFixedSession() ? " · x-key/x-iv del request capturado" : " · x-key/x-iv aleatorios") : "") + ")" : ""), p);
        baseRow.requestPlain = tr.active() ? tr.plainView(logical) : null;
        baseRow.responsePlain = base.plain;
        sink.add(baseRow);
        if (baseline.status() >= 400)
            api.logging().logToOutput("[AppSec Sweep] Aviso: la línea base de " + endpoint + " respondió " + baseline.status()
                    + ". Las comparaciones pueden no ser confiables.");

        // 4) Tecnología y chequeos pasivos (sin enviar requests)
        if (techs.isEmpty()) {
            sink.add(row(run, endpoint, host, modeLabel, envName, passiveCase(Profile.M_TECH, "Tecnología", "No identificada", logical),
                    base.rr, baseline.status(), baseline.length(), 0, Result.Verdict.INFO, "Sin indicadores claros de tecnología", p));
        }
        for (Map.Entry<String, String> t : techs.entrySet())
            sink.add(row(run, endpoint, host, modeLabel, envName, passiveCase(Profile.M_TECH, "Tecnología", TechFingerprint.name(t.getKey()), logical),
                    base.rr, baseline.status(), baseline.length(), 0, Result.Verdict.INFO, "Evidencia: " + t.getValue(), p));
        if (p.modules.contains(Profile.M_WEB)) {
            boolean https = captured.httpService().secure();
            for (WebChecks.Check ch : WebChecks.passive(baseHeaders, https, mode, p.sessionCookie))
                sink.add(row(run, endpoint, host, modeLabel, envName, passiveCase(Profile.M_WEB, ch.param(), ch.observed(), logical),
                        base.rr, baseline.status(), baseline.length(), 0, ch.verdict(), ch.reason(), p));
        }

        // 5) Generar pruebas
        Context ctx = new Context(logical, p, mode, tr, techs.keySet());
        ctx.markers = markers;
        List<TestCase> cases = new ArrayList<>();
        InputMutators.generate(ctx, cases);
        Boundary.generate(ctx, cases);
        Injections.generate(ctx, cases);
        PathTraversal.generate(ctx, cases);
        ParamPollution.generate(ctx, cases);
        RequestMutators.generate(ctx, cases);
        EncodedIds.generate(ctx, cases);
        WebChecks.cors(ctx, cases);
        JweTests.generate(ctx, Markers.extract(captured, null).clean, cases);
        HybridTests.generate(ctx, Markers.extract(captured, null).clean, cases);
        Discovery.generate(ctx, soft404, cases);
        if (cases.size() > p.maxTests) {
            api.logging().logToOutput("[AppSec Sweep] " + cases.size() + " pruebas generadas; se limitan a " + p.maxTests + " (maxPruebas).");
            cases = new ArrayList<>(cases.subList(0, p.maxTests));
        }
        api.logging().logToOutput("[AppSec Sweep] Corrida #" + run + " " + endpoint + " | modo " + modeLabel + " | ambiente " + envName
                + " | tecnología " + techs.keySet() + " | " + cases.size() + " pruebas");
        sink.runStarted(run, endpoint, cases.size());

        // 6) Ejecutar
        Map<Result.Verdict, AtomicInteger> counts = new EnumMap<>(Result.Verdict.class);
        for (Result.Verdict v : Result.Verdict.values()) counts.put(v, new AtomicInteger());
        ExecutorService exec = Executors.newFixedThreadPool(Math.max(1, p.threads));
        pool = exec;
        final String ml = modeLabel;
        for (TestCase tc : cases) {
            exec.submit(() -> {
                if (cancelled.get()) return;
                try {
                    if (p.delayMs > 0) Thread.sleep(p.delayMs);
                    Result r = execute(run, endpoint, host, ml, envName, tc, tr, baseline, mode, p);
                    counts.get(r.verdict).incrementAndGet();
                    sink.add(r);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                } catch (Throwable e) {
                    api.logging().logToError("[AppSec Sweep] Error en prueba " + tc.module + "/" + tc.param + ": " + e.getClass().getSimpleName());
                }
            });
        }
        exec.shutdown();
        exec.awaitTermination(6, TimeUnit.HOURS);
        pool = null;

        // 7) Pruebas secuenciales y controladas (fuera del pool)
        if (p.modules.contains(Profile.M_SMUGGLING) && !cancelled.get()) {
            api.logging().logToOutput("[AppSec Sweep] Smuggling por tiempos en " + endpoint + " (secuencial)");
            TestCase sc0 = new TestCase(Profile.M_SMUGGLING, "REQUEST", "-", "-", logical, TestCase.Expect.PROBE, "Smuggling");
            for (SmugglingProbe.Finding f : new SmugglingProbe(api, p.smugglingTimeoutMs, cancelled::get).run(tr.withEnvHeaders(logical))) {
                TestCase t = new TestCase(Profile.M_SMUGGLING, "HTTP/1.1", f.technique(), f.variant(), logical, TestCase.Expect.PROBE,
                        "Request Smuggling " + f.technique());
                Result r = row(run, endpoint, host, modeLabel, envName, f.rr() == null ? sc0 : t, f.rr(),
                        f.rr() != null && f.rr().response() != null ? f.rr().response().statusCode() : 0,
                        f.rr() != null && f.rr().response() != null ? f.rr().response().body().length() : 0, f.ms(), f.verdict(), f.reason(), p);
                r.test = t;
                counts.get(r.verdict).incrementAndGet();
                sink.add(r);
            }
        }
        if (p.modules.contains(Profile.M_RATELIMIT) && !cancelled.get()) {
            api.logging().logToOutput("[AppSec Sweep] Rate limit controlado en " + endpoint + " (máx. " + p.rlRequests + " requests)");
            RateLimitProbe.Sender sender = req -> send(tr, req, null).rr();
            for (RateLimitProbe.Finding f : new RateLimitProbe(api, p, cancelled::get).run(logical, baseline.status(), sender)) {
                TestCase t = new TestCase(Profile.M_RATELIMIT, "RÁFAGA", f.param(), f.observed(), logical, TestCase.Expect.PROBE, "Rate limit");
                Result r = row(run, endpoint, host, modeLabel, envName, t, f.rr(), f.status(),
                        f.rr() != null && f.rr().response() != null ? f.rr().response().body().length() : 0, f.ms(), f.verdict(), f.reason(), p);
                counts.get(r.verdict).incrementAndGet();
                sink.add(r);
            }
        }

        // 8) Flujos (secuenciales): de 1 a 3 según el request
        if (p.modules.contains(Profile.M_FLOW) && !cancelled.get()) {
            List<com.blackcore.appsecsweep.core.flow.Flow> flows = com.blackcore.appsecsweep.core.flow.FlowGenerator.generate(logical, env, p.maxFlows);
            api.logging().logToOutput("[AppSec Sweep] " + flows.size() + " flujo(s) en " + endpoint + ": "
                    + String.join(" · ", flows.stream().map(f -> f.name).toList()));
            com.blackcore.appsecsweep.core.flow.FlowRunner runner = new com.blackcore.appsecsweep.core.flow.FlowRunner(
                    w -> api.http().sendRequest(w), req -> env).transports(e -> e == env ? tr.sameSession().verbose(true) : new Transport(e).verbose(true));
            for (com.blackcore.appsecsweep.core.flow.Flow f : flows) {
                if (cancelled.get()) break;
                sink.flowGenerated(f);
                com.blackcore.appsecsweep.core.flow.FlowRunner.Run fr = runner.run(f, 0, cancelled::get);
                for (Result r : flowResults(run, endpoint, host, modeLabel, envName, fr, p, logical)) {
                    counts.get(r.verdict).incrementAndGet();
                    sink.add(r);
                }
            }
        }

        long secs = Math.max(1, (System.currentTimeMillis() - start) / 1000);
        String metrics = String.format(
                "Corrida #%d | %s | %d pruebas | %ds | %.1f req/s | OK %d | Falla %d | Revisar %d | Info %d | Error %d",
                run, endpoint, cases.size(), secs, (cases.size() + 1) / (double) secs,
                counts.get(Result.Verdict.CONTROL_OK).get(), counts.get(Result.Verdict.FALLA).get(),
                counts.get(Result.Verdict.REVISAR).get(), counts.get(Result.Verdict.INFO).get(),
                counts.get(Result.Verdict.ERROR_ENVIO).get());
        api.logging().logToOutput("[AppSec Sweep] " + metrics);
        sink.runFinished(run, metrics);
    }

    // ---------- Envío ----------

    private record Sent(HttpRequestResponse rr, HttpResponse resp, String plain, long ms) {
        String analysisBody() { return plain != null ? plain : resp == null ? "" : resp.bodyToString(); }
        int length() { return plain != null ? plain.length() : resp == null ? 0 : resp.body().length(); }
    }

    private Sent send(Transport tr, HttpRequest logical, HttpRequest wireOverride) throws Exception {
        return send(tr, logical, wireOverride, null);
    }

    private Sent send(Transport tr, HttpRequest logical, HttpRequest wireOverride, com.blackcore.appsecsweep.crypto.Hybrid.Session session) throws Exception {
        Transport.Wire w = wireOverride != null ? new Transport.Wire(wireOverride, session) : tr.seal(logical);
        long t0 = System.nanoTime();
        HttpRequestResponse rr = api.http().sendRequest(w.request());
        long ms = (System.nanoTime() - t0) / 1_000_000;
        HttpResponse resp = rr.response();
        String plain = resp == null ? null : tr.plainResponse(resp.bodyToString(), headers(resp), w.session());
        return new Sent(rr, resp, plain, ms);
    }

    private Result execute(int run, String endpoint, String host, String mode, String env, TestCase tc, Transport tr,
                           Classifier.Baseline baseline, Profile.Mode m, Profile p) {
        String ep = tc.endpointOverride != null ? tc.endpointOverride : endpoint;
        Sent s;
        try {
            s = send(tr, tc.request, tc.wireOverride, tc.session);
        } catch (Exception e) {
            return row(run, ep, host, mode, env, tc, null, 0, 0, 0, Result.Verdict.ERROR_ENVIO, "No se pudo cifrar/enviar: " + e.getMessage(), p);
        }
        if (s.resp == null)
            return row(run, ep, host, mode, env, tc, s.rr, 0, 0, s.ms, Result.Verdict.ERROR_ENVIO, "Sin respuesta (timeout o conexión rechazada)", p);
        Classifier.Resp resp = new Classifier.Resp(s.resp.statusCode(), s.length(), s.analysisBody(), headers(s.resp));
        Classifier.Verdicted v = Classifier.classify(tc, resp, baseline, m);
        Result r = row(run, ep, host, mode, env, tc, s.rr, resp.status(), resp.length(), s.ms, v.verdict(), v.reason(), p);
        if (tr.active() && tc.wireOverride == null) r.requestPlain = tr.plainView(tc.request);
        r.responsePlain = s.plain;
        return r;
    }

    private Result row(int run, String endpoint, String host, String mode, String env, TestCase tc, HttpRequestResponse rr,
                       int status, int len, long ms, Result.Verdict v, String reason, Profile p) {
        Result r = new Result();
        r.id = idCounter.incrementAndGet();
        r.run = run;
        r.endpoint = endpoint;
        r.host = host;
        r.mode = mode;
        r.environment = env;
        r.test = tc;
        r.rr = rr;
        r.status = status;
        r.length = len;
        r.timeMs = ms;
        r.verdict = v;
        r.reason = reason;
        r.validation = p.validationFor(tc.module);
        r.group = p.group;
        r.timestamp = System.currentTimeMillis();
        return r;
    }

    /** Resultado de un flujo ejecutado a mano → corrida nueva en la tarjeta indicada (módulo Flujos). */
    public void addFlowRun(com.blackcore.appsecsweep.core.flow.FlowRunner.Run fr, String group) {
        int run = runCounter.incrementAndGet();
        HttpRequest first = fr.steps().stream().map(com.blackcore.appsecsweep.core.flow.FlowRunner.StepRun::wire).filter(java.util.Objects::nonNull).findFirst().orElse(null);
        if (first == null) return;
        String host = first.httpService().host();
        String endpoint = first.method() + " " + host + pathOnly(first.path());
        Profile p = new Profile();
        if (group != null) p.group = group;
        sink.runStarted(run, endpoint, fr.steps().size());
        int n = 0;
        for (Result r : flowResults(run, endpoint, host, "Flujo", "-", fr, p, first)) { sink.add(r); n++; }
        sink.runFinished(run, "Flujo \"" + fr.flow().name + "\" → " + fr.verdict().label + " (" + n + " paso(s) con condiciones)");
    }

    /** Pasos de un flujo con condiciones → filas de resultados (módulo Flujos). */
    List<Result> flowResults(int run, String endpoint, String host, String mode, String env,
                             com.blackcore.appsecsweep.core.flow.FlowRunner.Run fr, Profile p, HttpRequest fallback) {
        List<Result> out = new ArrayList<>();
        String flowName = fr.flow().name.contains(" — ") ? fr.flow().name.substring(0, fr.flow().name.indexOf(" — ")) : fr.flow().name;
        for (com.blackcore.appsecsweep.core.flow.FlowRunner.StepRun s : fr.steps()) {
            if (s.skipped()) continue;
            com.blackcore.appsecsweep.core.flow.Flow.Step st = fr.flow().steps.get(s.index() - 1);
            if (st.checks.isEmpty() && s.verdict() != Result.Verdict.ERROR_ENVIO) continue; // pasos de referencia
            HttpRequest req = s.wire() != null ? s.wire() : fallback;
            TestCase t = new TestCase(Profile.M_FLOW, flowName, "Paso " + s.index() + ": " + s.name(), fr.flow().hypothesis,
                    req, TestCase.Expect.PROBE, flowName + " — " + fr.verdict().label + ": " + fr.summary());
            t.wire(req);
            Result r = row(run, endpoint, host, mode, env, t, s.rr(), s.status(), s.length(), s.ms(), s.verdict(), s.reason(), p);
            r.requestPlain = s.plainRequest();
            r.responsePlain = s.plainResponse();
            out.add(r);
        }
        return out;
    }

    private static TestCase passiveCase(String module, String param, String observed, HttpRequest req) {
        return new TestCase(module, "RESPONSE", param, observed, req, TestCase.Expect.PROBE, "Revisión pasiva de la línea base");
    }

    // ---------- Utilidades ----------

    static Map<String, String> headers(HttpResponse r) {
        Map<String, String> m = new LinkedHashMap<>();
        for (HttpHeader h : r.headers()) m.merge(h.name().toLowerCase(Locale.ROOT), h.value(), (a, b) -> a + "\n" + b);
        return m;
    }

    static String pathOnly(String p) {
        int q = p.indexOf('?');
        return q >= 0 ? p.substring(0, q) : p;
    }

    static Profile.Mode detectMode(HttpRequest req, Map<String, String> respHeaders, Set<String> techs) {
        String host = req.httpService().host().toLowerCase(Locale.ROOT);
        boolean apim = host.contains("apim") || techs.contains("azure-apim") || req.headerValue("Ocp-Apim-Subscription-Key") != null;
        if (apim) return Profile.Mode.APIM;
        String ct = respHeaders.getOrDefault("content-type", "").toLowerCase(Locale.ROOT);
        String accept = String.valueOf(req.headerValue("Accept")).toLowerCase(Locale.ROOT);
        boolean cookieOnly = req.headerValue("Cookie") != null && req.headerValue("Authorization") == null;
        if (ct.contains("html") || accept.startsWith("text/html") || cookieOnly) return Profile.Mode.WEB;
        return Profile.Mode.MICRO;
    }
}
