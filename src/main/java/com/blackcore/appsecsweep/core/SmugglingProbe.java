package com.blackcore.appsecsweep.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * HTTP Request Smuggling por tiempos (HTTP/1.1), no disruptivo:
 * - CL.TE: Content-Length corto + cuerpo chunked incompleto. Si el back-end usa TE, espera el siguiente chunk → timeout.
 * - TE.CL: chunk final "0" + Content-Length 1 byte mayor. Si el back-end usa CL, espera el byte faltante → timeout.
 * - Si una variante muestra CL.TE, NO se envía TE.CL (evita dejar prefijos en la conexión compartida).
 * - Cada sospecha se repite y se valida con un request de control; todo en secuencia.
 * Las variantes de Transfer-Encoding prueban ofuscaciones comunes entre proxy/gateway y servidor.
 */
final class SmugglingProbe {

    record Finding(String variant, String technique, Result.Verdict verdict, String reason, HttpRequestResponse rr, long ms) {}

    static final String[][] TE_VARIANTS = {
            {"Transfer-Encoding: chunked", "estándar"},
            {"Transfer-Encoding : chunked", "espacio antes de ':'"},
            {"Transfer-Encoding:\tchunked", "tabulación"},
            {"Transfer-Encoding: xchunked", "valor inválido xchunked"},
            {"Transfer-encoding: cHuNkEd", "mayúsculas mixtas"},
            {"Transfer-Encoding: chunked, identity", "lista chunked, identity"},
            {"Transfer-Encoding: chunked\r\nTransfer-Encoding: x", "TE duplicado"},
            {"X-Asw: 1\r\n Transfer-Encoding: chunked", "plegado de línea (obs-fold)"},
            {"X-Asw: 1\nTransfer-Encoding: chunked", "salto LF sin CR"},
    };

    private final MontoyaApi api;
    private final int timeoutMs;
    private final java.util.function.BooleanSupplier cancelled;

    SmugglingProbe(MontoyaApi api, int timeoutMs, java.util.function.BooleanSupplier cancelled) {
        this.api = api;
        this.timeoutMs = timeoutMs;
        this.cancelled = cancelled;
    }

    List<Finding> run(HttpRequest base) {
        List<Finding> out = new ArrayList<>();
        String host = base.httpService().host();
        String path = base.path();
        StringBuilder common = new StringBuilder();
        Set<String> skip = Set.of("host", "content-length", "transfer-encoding", "content-type", "connection", "te", "upgrade", "keep-alive");
        for (HttpHeader h : base.headers())
            if (!skip.contains(h.name().toLowerCase(Locale.ROOT))) common.append(h.name()).append(": ").append(h.value()).append("\r\n");

        // Control
        Timed ctl = send(base, raw(host, path, common, "Content-Length: 3", "", "x=1"));
        if (ctl.rr == null || ctl.rr.response() == null || ctl.timedOut) {
            out.add(new Finding("control", "-", Result.Verdict.ERROR_ENVIO,
                    "El request de control no respondió a tiempo por HTTP/1.1: no se puede evaluar smuggling", ctl.rr, ctl.ms));
            return out;
        }
        long threshold = Math.max(timeoutMs - 1000L, ctl.ms * 4 + 2500);
        boolean clteSeen = false;

        for (String[] v : TE_VARIANTS) {
            if (cancelled.getAsBoolean()) break;
            // CL.TE
            String clte = raw(host, path, common, "Content-Length: 4", v[0], "1\r\nZ\r\nQ");
            Timed p1 = send(base, clte);
            if (isSlow(p1, threshold)) {
                Timed p2 = send(base, clte);
                Timed c2 = send(base, raw(host, path, common, "Content-Length: 3", "", "x=1"));
                boolean confirmed = isSlow(p2, threshold) && !isSlow(c2, threshold);
                clteSeen |= confirmed;
                out.add(new Finding(v[1], "CL.TE", confirmed ? Result.Verdict.FALLA : Result.Verdict.REVISAR,
                        (confirmed ? "Posible CL.TE confirmado (timeout 2/2, control normal)" : "Timeout en CL.TE no reproducible (1/2)")
                                + " con '" + v[1] + "'. Confirmar manualmente con HTTP Request Smuggler", p1.rr, p1.ms));
            } else {
                out.add(new Finding(v[1], "CL.TE", Result.Verdict.CONTROL_OK, describe(p1) + " con '" + v[1] + "'", p1.rr, p1.ms));
            }
            // TE.CL (solo si no hubo indicios de CL.TE)
            if (clteSeen) {
                out.add(new Finding(v[1], "TE.CL", Result.Verdict.INFO, "Omitido para no envenenar la conexión: ya hay indicios de CL.TE", null, 0));
                continue;
            }
            if (cancelled.getAsBoolean()) break;
            String tecl = raw(host, path, common, "Content-Length: 6", v[0], "0\r\n\r\nX");
            Timed q1 = send(base, tecl);
            if (isSlow(q1, threshold)) {
                Timed q2 = send(base, tecl);
                Timed c3 = send(base, raw(host, path, common, "Content-Length: 3", "", "x=1"));
                boolean confirmed = isSlow(q2, threshold) && !isSlow(c3, threshold);
                out.add(new Finding(v[1], "TE.CL", confirmed ? Result.Verdict.FALLA : Result.Verdict.REVISAR,
                        (confirmed ? "Posible TE.CL confirmado (timeout 2/2, control normal)" : "Timeout en TE.CL no reproducible (1/2)")
                                + " con '" + v[1] + "'. Confirmar manualmente con HTTP Request Smuggler", q1.rr, q1.ms));
            } else {
                out.add(new Finding(v[1], "TE.CL", Result.Verdict.CONTROL_OK, describe(q1) + " con '" + v[1] + "'", q1.rr, q1.ms));
            }
        }
        return out;
    }

    private static String describe(Timed t) {
        if (t.rr == null || t.rr.response() == null) return "Sin respuesta";
        int s = t.rr.response().statusCode();
        return (s == 400 || s == 501 ? "Rechazado (" + s + ")" : "Sin desincronización (" + s + ")") + " en " + t.ms + " ms";
    }

    private static boolean isSlow(Timed t, long threshold) {
        return t.timedOut || t.ms >= threshold || t.rr == null || t.rr.response() == null;
    }

    private static String raw(String host, String path, StringBuilder common, String cl, String te, String body) {
        return "POST " + path + " HTTP/1.1\r\nHost: " + host + "\r\n" + common
                + "Content-Type: application/x-www-form-urlencoded\r\n" + cl + "\r\n" + (te.isEmpty() ? "" : te + "\r\n") + "\r\n" + body;
    }

    private record Timed(HttpRequestResponse rr, long ms, boolean timedOut) {}

    private Timed send(HttpRequest base, String raw) {
        HttpRequest req = HttpRequest.httpRequest(base.httpService(), ByteArray.byteArray(raw.getBytes(StandardCharsets.ISO_8859_1)));
        long t0 = System.nanoTime();
        HttpRequestResponse rr;
        try {
            rr = api.http().sendRequest(req, RequestOptions.requestOptions().withHttpMode(HttpMode.HTTP_1).withResponseTimeout(timeoutMs));
        } catch (NoSuchMethodError | NoClassDefFoundError old) {
            rr = api.http().sendRequest(req, HttpMode.HTTP_1); // versiones de Burp sin RequestOptions
        } catch (RuntimeException e) {
            rr = null;
        }
        long ms = (System.nanoTime() - t0) / 1_000_000;
        return new Timed(rr, ms, rr == null || rr.response() == null);
    }
}
