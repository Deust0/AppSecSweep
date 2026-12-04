package com.blackcore.appsecsweep.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Verificación controlada de rate limit / throttling:
 * - Ráfaga acotada (5–200 requests, concurrencia 1–5) que se DETIENE en la primera señal de limitación.
 * - Solo métodos idempotentes (GET/HEAD/OPTIONS) salvo autorización explícita.
 * - Registra 429/503 + Retry-After, cabeceras RateLimit-* / X-RateLimit-* y bloqueos (401/403 súbitos).
 * - Evasión (opcional): una sola solicitud por cabecera de IP (X-Forwarded-For, X-Real-IP, x-device-ip…),
 *   con request de control para descartar que la ventana haya expirado.
 */
final class RateLimitProbe {

    record Finding(String param, String observed, Result.Verdict verdict, String reason, HttpRequestResponse rr, long ms, int status) {}

    static final List<String> RL_HEADERS = List.of("ratelimit-limit", "ratelimit-remaining", "ratelimit-reset", "ratelimit-policy", "ratelimit",
            "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset", "x-rate-limit-limit", "x-rate-limit-remaining",
            "x-rate-limit-reset", "retry-after");
    static final List<String> IP_HEADERS = List.of("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "X-Originating-IP", "True-Client-IP",
            "CF-Connecting-IP", "Forwarded");

    interface Sender { HttpRequestResponse send(HttpRequest logical) throws Exception; }

    private final Profile p;
    private final java.util.function.BooleanSupplier cancelled;

    RateLimitProbe(MontoyaApi api, Profile p, java.util.function.BooleanSupplier cancelled) {
        this.p = p;
        this.cancelled = cancelled;
    }

    List<Finding> run(HttpRequest logical, int baselineStatus, Sender sender) throws InterruptedException {
        List<Finding> out = new ArrayList<>();
        String m = logical.method().toUpperCase(Locale.ROOT);
        boolean idempotent = m.equals("GET") || m.equals("HEAD") || m.equals("OPTIONS");
        if (!idempotent && !p.rlAllowNonIdempotent) {
            out.add(new Finding("Ráfaga", m, Result.Verdict.INFO, "Omitido: " + m + " no es idempotente. Habilítalo en el diálogo solo si el endpoint "
                    + "no crea ni modifica datos (o si QA lo autoriza)", null, 0, 0));
            return out;
        }
        if (baselineStatus >= 400) {
            out.add(new Finding("Ráfaga", "-", Result.Verdict.INFO, "Omitido: la línea base respondió " + baselineStatus, null, 0, 0));
            return out;
        }

        int n = Profile.clamp(p.rlRequests, 5, 200);
        AtomicBoolean stop = new AtomicBoolean();
        AtomicInteger sent = new AtomicInteger();
        ConcurrentSkipListMap<Integer, HttpRequestResponse> byIndex = new ConcurrentSkipListMap<>();
        ExecutorService ex = Executors.newFixedThreadPool(Profile.clamp(p.rlConcurrency, 1, 5));
        long start = System.nanoTime();
        for (int i = 1; i <= n; i++) {
            final int idx = i;
            ex.submit(() -> {
                if (stop.get() || cancelled.getAsBoolean()) return;
                try {
                    if (p.rlDelayMs > 0) Thread.sleep(p.rlDelayMs);
                    HttpRequestResponse rr = sender.send(logical);
                    sent.incrementAndGet();
                    byIndex.put(idx, rr);
                    if (rr.response() != null && limited(rr.response(), baselineStatus)) stop.set(true);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                } catch (Throwable t) {
                    stop.set(true);
                }
            });
        }
        ex.shutdown();
        ex.awaitTermination(10, TimeUnit.MINUTES);
        long ms = Math.max(1, (System.nanoTime() - start) / 1_000_000);
        double rps = sent.get() * 1000.0 / ms;

        Map.Entry<Integer, HttpRequestResponse> firstLimited = null;
        HttpRequestResponse last = null;
        for (Map.Entry<Integer, HttpRequestResponse> e : byIndex.entrySet()) {
            last = e.getValue();
            if (firstLimited == null && e.getValue().response() != null && limited(e.getValue().response(), baselineStatus)) firstLimited = e;
        }
        String rate = String.format(Locale.ROOT, "%d solicitudes en %.1f s (≈%.1f req/s, concurrencia %d)", sent.get(), ms / 1000.0, rps, p.rlConcurrency);
        if (firstLimited != null) {
            HttpResponse r = firstLimited.getValue().response();
            String ra = header(r, "retry-after");
            out.add(new Finding("Ráfaga", r.statusCode() + " en #" + firstLimited.getKey(), Result.Verdict.CONTROL_OK,
                    "Throttling activo: primera limitación en la solicitud #" + firstLimited.getKey() + " (" + r.statusCode() + ")"
                            + (ra != null ? ", Retry-After: " + ra : ", sin Retry-After") + ". " + rate, firstLimited.getValue(), ms, r.statusCode()));
            if (ra == null && r.statusCode() == 429)
                out.add(new Finding("Retry-After", "(ausente)", Result.Verdict.REVISAR, "La respuesta 429 no indica Retry-After", firstLimited.getValue(), 0, 429));
        } else {
            out.add(new Finding("Ráfaga", "sin limitación", Result.Verdict.REVISAR, "No se observó limitación: " + rate
                    + ". Confirmar el umbral esperado (puede ser mayor a esta ráfaga de prueba)", last, ms, last != null && last.response() != null ? last.response().statusCode() : 0));
        }

        // Cabeceras de rate limit
        if (last != null && last.response() != null) {
            List<String> found = new ArrayList<>();
            for (String h : RL_HEADERS) { String v = header(last.response(), h); if (v != null) found.add(h + ": " + v); }
            HttpRequestResponse first = byIndex.isEmpty() ? null : byIndex.firstEntry().getValue();
            String remFirst = first == null || first.response() == null ? null : remaining(first.response());
            String remLast = remaining(last.response());
            if (found.isEmpty())
                out.add(new Finding("Cabeceras RateLimit", "(ausentes)", Result.Verdict.INFO, "No expone cabeceras RateLimit/X-RateLimit (informativo)", last, 0, last.response().statusCode()));
            else if (remFirst != null && remFirst.equals(remLast) && byIndex.size() > 2)
                out.add(new Finding("Cabeceras RateLimit", String.join(" | ", found), Result.Verdict.REVISAR,
                        "El contador 'remaining' no disminuye durante la ráfaga (" + remFirst + ")", last, 0, last.response().statusCode()));
            else
                out.add(new Finding("Cabeceras RateLimit", String.join(" | ", found), Result.Verdict.CONTROL_OK, "Cabeceras de rate limit presentes", last, 0, last.response().statusCode()));
        }

        // Evasión por cabeceras de IP (solo si hubo limitación)
        if (firstLimited != null && p.rlTestBypass && !cancelled.getAsBoolean()) {
            List<String> hs = new ArrayList<>(IP_HEADERS);
            if (logical.headerValue("x-device-ip") != null) hs.add("x-device-ip");
            Random rnd = new Random();
            for (String h : hs) {
                String ip = "10." + rnd.nextInt(255) + "." + rnd.nextInt(255) + "." + (1 + rnd.nextInt(253));
                String v = h.equals("Forwarded") ? "for=" + ip : ip;
                try {
                    HttpRequestResponse rr = sender.send(logical.withHeader(h, v));
                    if (rr.response() == null) continue;
                    if (!limited(rr.response(), baselineStatus) && rr.response().statusCode() < 400) {
                        HttpRequestResponse ctl = sender.send(logical);
                        boolean stillLimited = ctl.response() != null && limited(ctl.response(), baselineStatus);
                        out.add(new Finding("Evasión " + h, v, stillLimited ? Result.Verdict.FALLA : Result.Verdict.REVISAR,
                                stillLimited ? "Throttling evadible cambiando " + h + " (el control sin la cabecera sigue limitado)"
                                        : "Aceptado con " + h + ", pero el control también: la ventana pudo expirar (no concluyente)",
                                rr, 0, rr.response().statusCode()));
                    } else {
                        out.add(new Finding("Evasión " + h, v, Result.Verdict.CONTROL_OK, "Sigue limitado con " + h + " (" + rr.response().statusCode() + ")",
                                rr, 0, rr.response().statusCode()));
                    }
                } catch (Exception ignored) { }
            }
        }
        return out;
    }

    static boolean limited(HttpResponse r, int baselineStatus) {
        int s = r.statusCode();
        if (s == 429) return true;
        if (s == 503 && header(r, "retry-after") != null) return true;
        return baselineStatus < 400 && (s == 403 || s == 401 || s == 420 || s == 509);
    }

    static String remaining(HttpResponse r) {
        String v = header(r, "ratelimit-remaining");
        if (v == null) v = header(r, "x-ratelimit-remaining");
        if (v == null) v = header(r, "x-rate-limit-remaining");
        return v;
    }

    static String header(HttpResponse r, String name) {
        for (HttpHeader h : r.headers()) if (h.name().equalsIgnoreCase(name)) return h.value();
        return null;
    }
}
