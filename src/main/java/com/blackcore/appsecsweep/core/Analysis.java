package com.blackcore.appsecsweep.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.*;

/**
 * Clasifica los resultados de cada corrida por endpoint, tipo de prueba y respuesta obtenida:
 * todas las pruebas de un mismo tipo que recibieron la "misma" respuesta (status + cuerpo normalizado + resultado)
 * forman un grupo. Cada grupo produce un detalle redactado: qué se probó, qué respondió, por qué no fue vulnerable
 * o por qué podría serlo, impacto y recomendación.
 */
public final class Analysis {
    private Analysis() {}

    /** Grupo de pruebas equivalentes. */
    public static final class Group {
        public final String tarjeta;
        public final int run;
        public final String endpoint;
        public final String module;
        public final Result.Verdict verdict;
        public final int status;
        public final String signature;
        public final String snippet;
        public final List<Result> items = new ArrayList<>();

        Group(String tarjeta, int run, String endpoint, String module, Result.Verdict verdict, int status, String signature, String snippet) {
            this.tarjeta = tarjeta; this.run = run; this.endpoint = endpoint; this.module = module;
            this.verdict = verdict; this.status = status; this.signature = signature; this.snippet = snippet;
        }

        public Result representative() { return items.get(0); }

        public long firstTs() { return items.stream().mapToLong(r -> r.timestamp).filter(t -> t > 0).min().orElse(0); }

        /** Parámetro → payloads probados (sin repetir, en orden). */
        public Map<String, List<String>> payloadsByParam() {
            Map<String, LinkedHashSet<String>> m = new LinkedHashMap<>();
            for (Result r : items) m.computeIfAbsent(r.test.param == null ? "-" : r.test.param, k -> new LinkedHashSet<>()).add(printable(r.test.payload));
            Map<String, List<String>> out = new LinkedHashMap<>();
            m.forEach((k, v) -> out.put(k, new ArrayList<>(v)));
            return out;
        }

        public String label() {
            return "HTTP " + (status == 0 ? "sin respuesta" : String.valueOf(status)) + " · " + verdict.label + " · " + items.size() + " prueba" + (items.size() == 1 ? "" : "s");
        }
    }

    /** Agrupa (sin la línea base). Orden: tarjeta, corrida, endpoint (orden de aparición), tipo de prueba, gravedad. */
    public static List<Group> group(List<Result> results) {
        Map<String, Group> m = new LinkedHashMap<>();
        Map<String, Integer> epOrder = new HashMap<>();
        for (Result r : results) {
            if (r.test == null || Profile.M_BASELINE.equals(r.test.module)) continue;
            epOrder.putIfAbsent(r.run + "|" + r.endpoint, epOrder.size());
            String body = bodyOf(r);
            String sig = signature(r.status, body);
            String key = r.group + "|" + r.run + "|" + r.endpoint + "|" + r.test.module + "|" + r.verdict + "|" + sig;
            m.computeIfAbsent(key, k -> new Group(r.group, r.run, r.endpoint, r.test.module, r.verdict, r.status, sig, snippet(body))).items.add(r);
        }
        List<String> moduleOrder = new ArrayList<>(Profile.MODULES.keySet());
        moduleOrder.add(0, Profile.M_TECH);
        List<Group> out = new ArrayList<>(m.values());
        out.sort(Comparator.<Group, String>comparing(g -> g.tarjeta)
                .thenComparingInt(g -> g.run)
                .thenComparingInt(g -> epOrder.getOrDefault(g.run + "|" + g.endpoint, 0))
                .thenComparingInt(g -> { int i = moduleOrder.indexOf(g.module); return i < 0 ? 999 : i; })
                .thenComparingInt(g -> -g.verdict.severity)
                .thenComparingInt(g -> -g.items.size()));
        return out;
    }

    static String bodyOf(Result r) {
        if (r.responsePlain != null) return r.responsePlain;
        if (r.rr == null || r.rr.response() == null) return "";
        String b = r.rr.response().bodyToString();
        return b == null ? "" : b;
    }

    /** Firma de la respuesta: status + cuerpo sin números, UUID, fechas ni valores que cambian entre requests. */
    public static String signature(int status, String body) {
        String n = body.length() > 4000 ? body.substring(0, 4000) : body;
        n = n.replaceAll("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "<uuid>")
                .replaceAll("\\d{4}-\\d{2}-\\d{2}[T ][0-9:.]+Z?([+-]\\d{2}:?\\d{2})?", "<fecha>")
                .replaceAll("[0-9a-fA-F]{16,}", "<hex>")
                .replaceAll("[A-Za-z0-9+/_-]{32,}={0,2}", "<token>")
                .replaceAll("\\d+", "#")
                .replaceAll("\\s+", " ").trim();
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest((status + "|" + n).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(h, 0, 6);
        } catch (Exception e) {
            return Integer.toHexString((status + "|" + n).hashCode());
        }
    }

    static String snippet(String body) {
        String s = body.replaceAll("\\s+", " ").trim();
        return s.length() > 220 ? s.substring(0, 220) + "…" : s;
    }

    static String printable(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder();
        for (char ch : s.toCharArray()) b.append(ch < 0x20 ? String.format("\\x%02x", (int) ch) : String.valueOf(ch));
        return b.length() > 120 ? b.substring(0, 120) + "…" : b.toString();
    }

    // ======================================================================
    // Redacción del detalle
    // ======================================================================

    /** Detalle de un grupo en Markdown (para copiar al informe o Confluence). */
    public static String markdown(Group g, java.util.function.Function<String, String> display) {
        Narratives.Template t = Narratives.of(g.module);
        Result r = g.representative();
        StringBuilder b = new StringBuilder();
        b.append("### ").append(t.title()).append(" — ").append(display.apply(g.endpoint)).append('\n');
        b.append("**Resultado:** ").append(g.verdict.label).append(" · **Tarjeta / HU:** ").append(g.tarjeta)
                .append(" · **Corrida:** #").append(g.run).append(g.firstTs() > 0 ? " (" + fmt(g.firstTs()) + ")" : "").append('\n');
        b.append("**Tipo de validación:** ").append(t.validationType()).append(" · **Diccionario:** ").append(r.validation).append('\n');
        b.append("**Referencias:** ").append(t.references()).append("\n\n");
        b.append("**Descripción de la prueba.** ").append(t.description()).append("\n\n");
        b.append("**Qué se probó.** ").append(tested(g)).append("\n\n");
        b.append("**Respuesta obtenida.** ").append(response(g)).append("\n\n");
        appendWhy(b, g, t, "**", "**");
        b.append("**Impacto.** ").append(t.impact()).append("\n\n");
        b.append("**Recomendación.** ").append(t.recommendation()).append('\n');
        return b.toString();
    }

    /** Detalle de un grupo en HTML (vista en la extensión). */
    public static String html(Group g, java.util.function.Function<String, String> display) {
        Narratives.Template t = Narratives.of(g.module);
        Result r = g.representative();
        String color = switch (g.verdict) {
            case FALLA -> "#D64545"; case REVISAR -> "#E0A100"; case CONTROL_OK -> "#2E9E5B"; case ERROR_ENVIO -> "#E07B39"; default -> "#8A94A6";
        };
        StringBuilder b = new StringBuilder("<html><body style='font-family:sans-serif;font-size:11px;margin:8px'>");
        b.append("<div style='font-size:14px;font-weight:bold'>").append(esc(t.title())).append("</div>");
        b.append("<div style='color:#6B7280'>").append(esc(display.apply(g.endpoint))).append(" · Tarjeta ").append(esc(g.tarjeta))
                .append(" · Corrida #").append(g.run).append(g.firstTs() > 0 ? " (" + fmt(g.firstTs()) + ")" : "").append("</div><br>");
        b.append("<span style='background:").append(color).append(";color:white;padding:2px 8px;font-weight:bold'>&nbsp;")
                .append(esc(g.verdict.label)).append("&nbsp;</span>&nbsp; <b>").append(g.items.size()).append("</b> prueba(s) con la misma respuesta<br><br>");
        b.append("<table cellpadding='3' style='font-size:11px'>");
        row(b, "Tipo de validación", t.validationType());
        row(b, "Validación (diccionario)", r.validation);
        row(b, "Referencias", t.references());
        b.append("</table><br>");
        b.append("<b>Descripción de la prueba</b><br>").append(esc(t.description())).append("<br><br>");
        b.append("<b>Qué se probó</b><br>").append(esc(tested(g))).append("<br><br>");
        b.append("<b>Respuesta obtenida</b><br>").append(esc(response(g))).append("<br><br>");
        StringBuilder why = new StringBuilder();
        appendWhy(why, g, t, "<b>", "</b>");
        b.append(why.toString().replace("\n\n", "<br><br>").replace("\n", "<br>"));
        b.append("<b>Impacto</b><br>").append(esc(t.impact())).append("<br><br>");
        b.append("<b>Recomendación</b><br>").append(esc(t.recommendation()));
        b.append("</body></html>");
        return b.toString();
    }

    /** Resumen de un tipo de prueba en un endpoint (todos sus grupos). */
    public static String moduleSummary(List<Group> gs, java.util.function.Function<String, String> display) {
        if (gs.isEmpty()) return "";
        Group f = gs.get(0);
        Narratives.Template t = Narratives.of(f.module);
        int total = gs.stream().mapToInt(g -> g.items.size()).sum();
        StringBuilder b = new StringBuilder();
        b.append("### ").append(t.title()).append(" — ").append(display.apply(f.endpoint)).append('\n');
        b.append("Se ejecutaron ").append(total).append(" pruebas de este tipo en la corrida #").append(f.run)
                .append(". Las respuestas se agruparon en ").append(gs.size()).append(" comportamiento(s):\n\n");
        for (Group g : gs) b.append("- ").append(g.label()).append(g.snippet.isEmpty() ? "" : " — `" + g.snippet.replace("`", "'") + "`").append('\n');
        Result.Verdict worst = gs.stream().map(g -> g.verdict).max(Comparator.comparingInt(v -> v.severity)).orElse(Result.Verdict.INFO);
        b.append("\n**Conclusión:** ");
        if (worst == Result.Verdict.FALLA) b.append("se identificaron respuestas que evidencian una falla. ").append(t.whyYes());
        else if (worst == Result.Verdict.REVISAR) b.append("hay comportamientos que requieren confirmación manual. ").append(t.whyYes());
        else b.append("no fue vulnerable en esta prueba. ").append(t.whyNot());
        b.append('\n');
        return b.toString();
    }

    private static void appendWhy(StringBuilder b, Group g, Narratives.Template t, String bo, String bc) {
        switch (g.verdict) {
            case CONTROL_OK, INFO -> {
                b.append(bo).append("Por qué no fue vulnerable.").append(bc).append(' ').append(t.whyNot())
                        .append(" Evidencia: ").append(g.items.size()).append(" de ").append(g.items.size())
                        .append(" pruebas obtuvieron ").append(g.status == 0 ? "la misma respuesta" : "HTTP " + g.status).append(".\n\n");
                b.append(bo).append("Por qué podría serlo (riesgo residual).").append(bc).append(' ').append(t.whyYes()).append("\n\n");
            }
            case FALLA -> {
                b.append(bo).append("Por qué sí es vulnerable (hallazgo).").append(bc).append(' ').append(reasons(g)).append(' ').append(t.whyYes()).append("\n\n");
                b.append(bo).append("Qué debería ocurrir.").append(bc).append(' ').append(t.whyNot()).append("\n\n");
            }
            case REVISAR -> {
                b.append(bo).append("Por qué podría ser vulnerable (por confirmar).").append(bc).append(' ').append(reasons(g)).append(' ').append(t.whyYes()).append("\n\n");
                b.append(bo).append("Cuándo no sería vulnerable.").append(bc).append(' ').append(t.whyNot()).append("\n\n");
            }
            default -> b.append(bo).append("Observación.").append(bc).append(' ').append(reasons(g)).append("\n\n");
        }
    }

    /** Máximo de payloads que se listan en "Qué se probó" (los más representativos, sean o no explotables). */
    static final int TOP_PAYLOADS = 10;

    /**
     * "Qué se probó": endpoint, parámetros donde se inyectó (agrupados por ubicación: body, request parameters, cabeceras…)
     * y solo los payloads más relevantes, no la lista completa.
     */
    static String tested(Group g) {
        Map<String, LinkedHashSet<String>> byLoc = new LinkedHashMap<>();
        Set<String> params = new LinkedHashSet<>();
        for (Result r : g.items) {
            String p = r.test.param == null || r.test.param.isBlank() ? "-" : r.test.param;
            if ("-".equals(p)) continue;
            byLoc.computeIfAbsent(locationLabel(r.test.location), k -> new LinkedHashSet<>()).add(p);
            params.add(locationLabel(r.test.location) + "|" + p);
        }
        StringBuilder b = new StringBuilder("Se enviaron ").append(g.items.size()).append(" variante(s) sobre 1 endpoint (")
                .append(g.endpoint).append(")");
        if (params.isEmpty()) b.append(", sin parámetros individuales (prueba sobre el request completo).");
        else {
            b.append(", inyectando en ").append(params.size()).append(" parámetro(s) — ");
            int i = 0;
            for (Map.Entry<String, LinkedHashSet<String>> e : byLoc.entrySet()) {
                if (i++ > 0) b.append(" · ");
                b.append(e.getKey()).append(": ").append(String.join(", ", e.getValue()));
            }
            b.append('.');
        }
        List<String> top = relevantPayloads(g, TOP_PAYLOADS);
        int distinct = distinctFragments(g).size();
        if (!top.isEmpty()) {
            b.append(" Payloads más relevantes (").append(top.size()).append(distinct > top.size() ? " de " + distinct + " distintos" : "").append("): ");
            for (int k = 0; k < top.size(); k++) b.append(k == 0 ? "" : "  ").append('`').append(top.get(k).replace("`", "'")).append('`');
            b.append('.');
        }
        return b.toString();
    }

    /** Ubicación legible del parámetro inyectado. */
    static String locationLabel(String loc) {
        if (loc == null) return "Request";
        return switch (loc) {
            case "JSON", "BODY", "FORM" -> "Body";
            case "QUERY" -> "Request parameters (query)";
            case "HEADER", "CORS" -> "Cabeceras";
            case "RESPONSE" -> "Respuesta (revisión pasiva)";
            case "COOKIE" -> "Cookies";
            case "PATH" -> "Ruta";
            case "MARCADOR" -> "Puntos marcados (§)";
            default -> "Request completo";
        };
    }

    /** Parte inyectada de cada payload (sin el valor original del parámetro) → veces que se envió. */
    static Map<String, Integer> distinctFragments(Group g) {
        Map<String, Integer> out = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> e : g.payloadsByParam().entrySet()) {
            List<String> vals = e.getValue();
            String base = vals.size() > 2 ? commonPrefix(vals) : "";
            for (String v : vals) {
                String f = !base.isEmpty() && v.startsWith(base) && v.length() > base.length() ? v.substring(base.length()) : v;
                if (f.length() > 48) f = f.substring(0, 48) + "…";
                if (!f.isEmpty()) out.merge(f, 1, Integer::sum);
            }
        }
        return out;
    }

    /** Los N payloads más representativos: metacaracteres, palabras clave de inyección y casos límite primero. */
    static List<String> relevantPayloads(Group g, int n) {
        Map<String, Integer> frags = distinctFragments(g);
        List<String> order = new ArrayList<>(frags.keySet());
        List<String> ranked = new ArrayList<>(order);
        ranked.sort(Comparator.<String>comparingInt(f -> -relevance(f)).thenComparingInt(order::indexOf));
        return new ArrayList<>(ranked.subList(0, Math.min(n, ranked.size())));
    }

    private static final String[] KEYWORDS = {"<script", "onerror", "javascript:", "select", "union", " or ", "sleep", "../", "..\\",
            "${", "{{", "<%", "#{", "%00", "\\x00", "/etc/", "win.ini", "<!entity", "$where", "$ne", "|", ";", "`", "'", "\""};

    static int relevance(String f) {
        String l = f.toLowerCase(Locale.ROOT);
        int s = 0;
        for (String k : KEYWORDS) if (l.contains(k)) s += 6;
        for (char ch : f.toCharArray()) if (!Character.isLetterOrDigit(ch) && ch != ' ') s += 3;
        if (f.startsWith("(") || f.startsWith("A x ")) s += 8; // vacío / largo: casos límite
        if (f.length() > 30) s -= (f.length() - 30) / 6;     // los largos se leen peor en el informe
        return s;
    }

    /** Prefijo común de los payloads (el valor original) ignorando los especiales "(vacío)", "A x 5000". */
    static String commonPrefix(List<String> vals) {
        String p = null;
        for (String v : vals) {
            if (v.startsWith("(") || v.startsWith("A x ")) continue;
            if (p == null) { p = v; continue; }
            int n = 0;
            while (n < p.length() && n < v.length() && p.charAt(n) == v.charAt(n)) n++;
            p = p.substring(0, n);
        }
        return p == null || p.length() < 2 ? "" : p;
    }

    private static String response(Group g) {
        Result r = g.representative();
        String body = g.snippet.isEmpty() ? "(sin cuerpo)" : g.snippet;
        return (g.status == 0 ? "Sin respuesta" : "HTTP " + g.status) + " · " + r.length + " bytes · cuerpo: " + body
                + " — en " + g.items.size() + " de " + g.items.size() + " pruebas del grupo.";
    }

    private static String reasons(Group g) {
        LinkedHashSet<String> rs = new LinkedHashSet<>();
        for (Result r : g.items) { if (r.reason != null) rs.add(r.reason); if (rs.size() >= 3) break; }
        return "Motivo: " + String.join("; ", rs) + ".";
    }

    private static void row(StringBuilder b, String k, String v) {
        b.append("<tr><td style='color:#6B7280'>").append(esc(k)).append("</td><td>").append(esc(v)).append("</td></tr>");
    }

    public static String esc(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    static String fmt(long ts) { return new SimpleDateFormat("dd/MM/yyyy HH:mm").format(new Date(ts)); }

    /** Informe Markdown de un conjunto de grupos (tarjeta, corrida o endpoint), ordenado. */
    public static String report(String title, List<Group> gs, java.util.function.Function<String, String> display) {
        StringBuilder b = new StringBuilder("# ").append(title).append("\n\n");
        EnumMap<Result.Verdict, Integer> c = new EnumMap<>(Result.Verdict.class);
        for (Group g : gs) c.merge(g.verdict, g.items.size(), Integer::sum);
        b.append("Pruebas: ").append(gs.stream().mapToInt(g -> g.items.size()).sum()).append(" · Fallas: ").append(c.getOrDefault(Result.Verdict.FALLA, 0))
                .append(" · Revisar: ").append(c.getOrDefault(Result.Verdict.REVISAR, 0)).append(" · Controles OK: ").append(c.getOrDefault(Result.Verdict.CONTROL_OK, 0)).append("\n\n");
        String lastEp = null;
        for (Group g : gs) {
            String ep = "Corrida #" + g.run + " · " + display.apply(g.endpoint);
            if (!ep.equals(lastEp)) { b.append("## ").append(ep).append("\n\n"); lastEp = ep; }
            b.append(markdown(g, display)).append('\n');
        }
        return b.toString();
    }
}
