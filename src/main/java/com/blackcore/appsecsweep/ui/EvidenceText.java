package com.blackcore.appsecsweep.ui;

import com.blackcore.appsecsweep.core.Classifier;
import com.blackcore.appsecsweep.core.Narratives;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.core.TestCase;

import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Qué señalar en la captura de evidencia: dónde se colocó el payload (diferencia contra la línea base de la corrida),
 * la línea de estado de la respuesta y la parte de la respuesta que sostiene el resultado (indicador, error,
 * valor reflejado, cabecera, mensaje de rechazo). Los rangos se ubican luego en los editores de Burp.
 */
final class EvidenceText {
    private EvidenceText() {}

    static final Color PAYLOAD = new Color(0x2563EB);
    static final String PLAIN_TAG_REQ = "[cuerpo en texto plano antes de cifrar]";
    static final String PLAIN_TAG_RESP = "[respuesta descifrada]";

    /** Zona a resaltar: rango de caracteres en el texto, etiqueta y color. */
    record Mark(int start, int end, String label, Color color) {}

    static String requestText(Result r, boolean plain) {
        if (r.rr == null) return "";
        String raw = new String(r.rr.request().toByteArray().getBytes(), StandardCharsets.UTF_8).replace("\r", "");
        if (plain && r.requestPlain != null) return headersOnly(raw) + "\n\n" + PLAIN_TAG_REQ + "\n" + r.requestPlain;
        return raw;
    }

    static String responseText(Result r, boolean plain) {
        if (r.rr == null || r.rr.response() == null) return "(sin respuesta)";
        String raw = new String(r.rr.response().toByteArray().getBytes(), StandardCharsets.UTF_8).replace("\r", "");
        if (raw.length() > 60000) raw = raw.substring(0, 60000) + "\n…[truncado]";
        if (plain && r.responsePlain != null) return headersOnly(raw) + "\n\n" + PLAIN_TAG_RESP + "\n" + r.responsePlain;
        return raw;
    }

    private static String headersOnly(String raw) {
        int i = raw.indexOf("\n\n");
        return i < 0 ? raw : raw.substring(0, i);
    }

    // ======================================================================
    // Dónde está el payload: diferencia por líneas contra la línea base
    // ======================================================================

    static void payloadMarks(Result r, String req, String baseReq, List<Mark> marks, List<String> notes) {
        String label = "PAYLOAD · " + Profile.shortName(r.test.module) + ": " + clip(ResultStore.printable(r.test.payload), 46);
        if (baseReq == null || baseReq.equals(req)) {
            // Sin línea base: buscar el valor probado o el nombre del parámetro
            int i = find(req, r.test.reflectionProbe);
            if (i < 0) i = find(req, r.test.param);
            if (i >= 0) {
                String needle = r.test.reflectionProbe != null && find(req, r.test.reflectionProbe) >= 0 ? r.test.reflectionProbe : r.test.param;
                marks.add(new Mark(i, i + needle.length(), label, PAYLOAD));
            } else if (baseReq != null) notes.add("El request enviado es idéntico a la línea base (prueba de reenvío o control).");
            return;
        }
        String[] t = req.split("\n", -1);
        String[] b = baseReq.split("\n", -1);
        int tBody = bodyStart(t), bBody = bodyStart(b);
        Map<String, String> bHeaders = new LinkedHashMap<>();
        for (int i = 1; i < bBody; i++) { String n = headerName(b[i]); if (n != null) bHeaders.putIfAbsent(n, b[i]); }
        Set<String> tHeaders = new HashSet<>();
        Set<String> bLines = new HashSet<>(Arrays.asList(b));
        int offset = 0;
        boolean first = true;
        for (int i = 0; i < t.length; i++) {
            String line = t[i];
            String hn = i > 0 && i < tBody ? headerName(line) : null;
            if (hn != null) tHeaders.add(hn);
            boolean skip = hn != null && (hn.equals("content-length") || hn.equals("host")) || line.equals(PLAIN_TAG_REQ);
            if (!skip && !line.isEmpty() && !bLines.contains(line)) {
                String counterpart = i == 0 ? b[0] : hn != null ? bHeaders.get(hn)
                        : (i >= tBody && bBody + (i - tBody) < b.length ? b[bBody + (i - tBody)] : null);
                int s = 0, e = line.length();
                if (counterpart != null) {
                    int[] d = diffSpan(line, counterpart);
                    s = d[0];
                    e = d[1];
                    if (e <= s) { s = Math.max(0, Math.min(s, line.length() - 1)); e = Math.min(line.length(), s + 1); }
                }
                String l = first ? label : (hn != null && counterpart == null ? "Cabecera agregada: " + clip(line, 40) : "También cambia");
                marks.add(new Mark(offset + s, offset + e, l, PAYLOAD));
                first = false;
            }
            offset += line.length() + 1;
        }
        for (Map.Entry<String, String> h : bHeaders.entrySet()) {
            if (h.getKey().equals("content-length") || h.getKey().equals("host") || h.getKey().equals("content-type") && Profile.M_STRUCT.equals(r.test.module)) continue;
            if (!tHeaders.contains(h.getKey())) notes.add("✂ Cabecera eliminada en esta prueba: " + clip(h.getValue(), 90));
        }
        if (marks.isEmpty() && notes.isEmpty()) notes.add("Sin diferencias visibles contra la línea base: " + r.test.note);
    }

    private static int bodyStart(String[] lines) {
        for (int i = 0; i < lines.length; i++) if (lines[i].isEmpty()) return i + 1;
        return lines.length;
    }

    private static String headerName(String line) {
        int c = line.indexOf(':');
        if (c <= 0 || line.startsWith(" ") || line.contains(" ") && line.indexOf(' ') < c) return null;
        return line.substring(0, c).trim().toLowerCase(Locale.ROOT);
    }

    /** Rango [s, e) de la línea que difiere de su contraparte (prefijo y sufijo comunes). */
    static int[] diffSpan(String a, String b) {
        int p = 0;
        while (p < a.length() && p < b.length() && a.charAt(p) == b.charAt(p)) p++;
        int sa = a.length(), sb = b.length();
        while (sa > p && sb > p && a.charAt(sa - 1) == b.charAt(sb - 1)) { sa--; sb--; }
        // Extiende a un token legible (hasta comillas, & o espacio) para enmarcar el valor completo
        int s = p, e = sa;
        while (s > 0 && "\"&=?/ :,{[".indexOf(a.charAt(s - 1)) < 0 && p - s < 40) s--;
        while (e < a.length() && "\"& ,}]".indexOf(a.charAt(e)) < 0 && e - sa < 40) e++;
        return new int[]{s, e};
    }

    // ======================================================================
    // Qué destacar en la respuesta
    // ======================================================================

    static List<Mark> responseMarks(Result r, String resp) {
        List<Mark> out = new ArrayList<>();
        Color vc = Palette.strong(r.verdict);
        int nl = resp.indexOf('\n');
        int statusEnd = nl < 0 ? resp.length() : nl;
        out.add(new Mark(0, statusEnd, "RESPUESTA: " + statusLabel(r), vc));

        String low = resp.toLowerCase(Locale.ROOT);
        int body = resp.indexOf("\n\n");
        int bodyStart = body < 0 ? resp.length() : body + 2;
        String lead = switch (r.verdict) {
            case FALLA -> "EVIDENCIA DEL HALLAZGO: ";
            case REVISAR -> "A REVISAR: ";
            case CONTROL_OK -> "EVIDENCIA DEL CONTROL: ";
            default -> "DETALLE: ";
        };
        List<String> candidates = new ArrayList<>();
        TestCase t = r.test;
        for (String ind : t.indicators) {
            String il = ind.toLowerCase(Locale.ROOT);
            if (il.startsWith("header:")) candidates.add("\n" + il.substring(7) + ":");
            else if (il.startsWith("location:")) candidates.add("\nlocation:");
            else candidates.add(il);
        }
        Matcher q = Pattern.compile("\"([^\"]{2,80})\"").matcher(r.reason == null ? "" : r.reason);
        while (q.find()) candidates.add(q.group(1).toLowerCase(Locale.ROOT));
        if (t.reflectionProbe != null && (t.reflectionProbe.contains("<") || t.reflectionProbe.contains(">"))) candidates.add(t.reflectionProbe.toLowerCase(Locale.ROOT));
        if (Profile.M_RATELIMIT.equals(t.module)) { candidates.add("\nretry-after:"); candidates.add("ratelimit-remaining:"); }
        if (Profile.M_WEB.equals(t.module) && "CORS".equals(t.location)) candidates.add("\naccess-control-allow-origin:");
        if (Profile.M_HPP.equals(t.module)) candidates.add("appsec_hpp");
        if (r.verdict == Result.Verdict.FALLA || r.verdict == Result.Verdict.REVISAR)
            for (String m : Classifier.LEAK_MARKERS) candidates.add(m);

        for (String c : candidates) {
            if (c == null || c.isBlank()) continue;
            int i = low.indexOf(c);
            if (i < 0) continue;
            int s = c.startsWith("\n") ? i + 1 : i;
            int e = c.startsWith("\n") ? lineEnd(resp, s) : i + c.length();
            if (s < statusEnd) continue;
            out.add(new Mark(s, e, lead + clip(resp.substring(s, e).trim(), 52), vc));
            return out;
        }
        // Sin indicador: el cuerpo (mensaje de error o contenido) es lo que se muestra como evidencia
        int s = bodyStart;
        while (s < resp.length() && Character.isWhitespace(resp.charAt(s))) s++;
        if (resp.startsWith(PLAIN_TAG_RESP, s)) { s += PLAIN_TAG_RESP.length(); while (s < resp.length() && Character.isWhitespace(resp.charAt(s))) s++; }
        if (s < resp.length()) {
            int e = Math.min(lineEnd(resp, s), s + 220);
            String what = r.verdict == Result.Verdict.CONTROL_OK ? "mensaje de rechazo controlado" : r.verdict == Result.Verdict.INFO ? "respuesta igual a la línea base" : "contenido devuelto";
            out.add(new Mark(s, e, lead + what, vc));
        }
        return out;
    }

    private static String statusLabel(Result r) {
        String s = r.status == 0 ? "sin respuesta" : "HTTP " + r.status;
        return switch (r.verdict) {
            case CONTROL_OK -> s + " · rechazado (control OK)";
            case FALLA -> s + (r.status >= 400 ? " · error expuesto / falla" : " · aceptado / falla");
            case REVISAR -> s + " · revisar";
            default -> s;
        };
    }

    private static int lineEnd(String s, int from) {
        int e = s.indexOf('\n', from);
        return e < 0 ? s.length() : e;
    }

    private static int find(String hay, String needle) {
        if (needle == null || needle.isEmpty()) return -1;
        return hay.indexOf(needle);
    }

    static String clip(String s, int n) {
        if (s == null) return "";
        s = s.replace("\n", " ");
        return s.length() > n ? s.substring(0, n) + "…" : s;
    }
}
