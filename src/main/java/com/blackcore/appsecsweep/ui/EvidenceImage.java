package com.blackcore.appsecsweep.ui;

import com.blackcore.appsecsweep.core.Classifier;
import com.blackcore.appsecsweep.core.Narratives;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.core.TestCase;

import java.awt.*;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Imagen de evidencia anotada, lista para el informe:
 * - Banda superior con el tipo de prueba, resultado, endpoint, parámetro, validación y motivo.
 * - Request y response lado a lado.
 * - Recuadro + flecha + etiqueta en: dónde se colocó el payload (diferencia contra la línea base de la corrida),
 *   la línea de estado de la respuesta y la parte de la respuesta que sostiene el resultado (indicador, error,
 *   valor reflejado, cabecera, mensaje de rechazo).
 */
final class EvidenceImage {
    private EvidenceImage() {}

    static final Color PAYLOAD = new Color(0x2563EB);
    static final int W = 1900;
    static final int PAD = 22;
    static final int GUTTER = 270;
    static final int HEADER_H = 128;
    static final int MAX_LINES = 44;
    static final Font MONO = new Font(Font.MONOSPACED, Font.PLAIN, 13);
    static final String PLAIN_TAG_REQ = "[cuerpo en texto plano antes de cifrar]";
    static final String PLAIN_TAG_RESP = "[respuesta descifrada]";

    /** Zona a resaltar: rango de caracteres en el texto, etiqueta y color. */
    record Mark(int start, int end, String label, Color color) {}

    // ======================================================================
    // Entrada
    // ======================================================================

    /**
     * @param r        prueba
     * @param baseline línea base de la misma corrida y endpoint (puede ser null)
     * @param endpoint texto del endpoint (alias si existe)
     * @param plain    usar el texto plano (gatekeepers con cifrado) si existe
     */
    static BufferedImage render(Result r, Result baseline, String endpoint, boolean plain) {
        String req = requestText(r, plain);
        String resp = responseText(r, plain);
        String baseReq = baseline == null ? null : requestText(baseline, plain);

        List<Mark> reqMarks = new ArrayList<>();
        List<String> notes = new ArrayList<>();
        payloadMarks(r, req, baseReq, reqMarks, notes);
        List<Mark> respMarks = responseMarks(r, resp);

        // Medidas
        BufferedImage probe = new BufferedImage(1, 1, BufferedImage.TYPE_INT_RGB);
        Graphics2D pg = probe.createGraphics();
        pg.setFont(MONO);
        FontMetrics fm = pg.getFontMetrics();
        pg.dispose();
        int colW = (W - PAD * 3) / 2;
        int textW = colW - GUTTER - 24;
        int cpl = Math.max(30, textW / fm.charWidth('m'));
        int lineH = fm.getHeight() + 8;

        Layout lreq = layout(req, reqMarks, cpl);
        Layout lres = layout(resp, respMarks, cpl);
        int rows = Math.max(lreq.rows.size(), lres.rows.size());
        int panelH = 34 + rows * lineH + 20 + (notes.isEmpty() ? 0 : 24 * notes.size());
        int H = HEADER_H + PAD + panelH + 40;

        BufferedImage img = new BufferedImage(W, H, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setColor(new Color(0xF3F5F9));
        g.fillRect(0, 0, W, H);

        header(g, r, endpoint);
        int top = HEADER_H + PAD;
        panel(g, PAD, top, colW, panelH, "REQUEST" + (plain && r.requestPlain != null ? " (texto plano antes de cifrar)" : ""), lreq, fm, lineH, notes);
        panel(g, PAD * 2 + colW, top, colW, panelH, "RESPONSE" + (plain && r.responsePlain != null ? " (descifrada)" : ""), lres, fm, lineH, List.of());

        g.setFont(Palette.font(Font.PLAIN, 11));
        g.setColor(Palette.MUTED);
        g.drawString("AppSec Sweep · prueba #" + r.id + " · corrida #" + r.run + " · tarjeta " + r.group + " · "
                + new SimpleDateFormat("dd/MM/yyyy HH:mm").format(new Date(r.timestamp > 0 ? r.timestamp : System.currentTimeMillis())), PAD, H - 14);
        g.dispose();
        return img;
    }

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

    // ======================================================================
    // Maquetación: líneas visuales con ajuste y ventana alrededor de lo marcado
    // ======================================================================

    /** Línea visual: texto, offset de inicio en el texto original; o separador de líneas omitidas. */
    record Row(String text, int start, boolean gap) {}

    static final class Layout {
        final List<Row> rows = new ArrayList<>();
        final List<Mark> marks;
        Layout(List<Mark> m) { marks = m; }
    }

    static Layout layout(String text, List<Mark> marks, int cpl) {
        List<Row> all = new ArrayList<>();
        int off = 0;
        for (String line : text.split("\n", -1)) {
            if (line.isEmpty()) all.add(new Row("", off, false));
            for (int i = 0; i < line.length(); i += cpl) all.add(new Row(line.substring(i, Math.min(line.length(), i + cpl)), off + i, false));
            off += line.length() + 1;
        }
        Layout l = new Layout(marks);
        if (all.size() <= MAX_LINES) { l.rows.addAll(all); return l; }
        // Mantener: primeras líneas (línea de estado / request line + cabeceras) y ventanas alrededor de cada marca
        boolean[] keep = new boolean[all.size()];
        for (int i = 0; i < Math.min(8, all.size()); i++) keep[i] = true;
        for (Mark m : marks) {
            int r = rowOf(all, m.start());
            for (int i = Math.max(0, r - 3); i <= Math.min(all.size() - 1, rowOf(all, Math.max(m.start(), m.end() - 1)) + 3); i++) keep[i] = true;
        }
        int kept = 0;
        for (boolean k : keep) if (k) kept++;
        for (int i = 0; i < all.size() && kept < MAX_LINES; i++) if (!keep[i]) { keep[i] = true; kept++; }
        int omitted = 0;
        for (int i = 0; i < all.size(); i++) {
            if (keep[i]) {
                if (omitted > 0) { l.rows.add(new Row("⋯  " + omitted + " línea(s) omitida(s)", -1, true)); omitted = 0; }
                l.rows.add(all.get(i));
            } else omitted++;
        }
        if (omitted > 0) l.rows.add(new Row("⋯  " + omitted + " línea(s) omitida(s)", -1, true));
        return l;
    }

    private static int rowOf(List<Row> rows, int pos) {
        int best = 0;
        for (int i = 0; i < rows.size(); i++) if (rows.get(i).start() <= pos) best = i; else break;
        return best;
    }

    // ======================================================================
    // Dibujo
    // ======================================================================

    private static void header(Graphics2D g, Result r, String endpoint) {
        g.setColor(Palette.HEADER_BG);
        g.fillRect(0, 0, W, HEADER_H);
        Narratives.Template t = Narratives.of(r.test.module);
        // Chip del resultado
        g.setFont(Palette.font(Font.BOLD, 16));
        String chip = r.verdict.label;
        int cw = g.getFontMetrics().stringWidth(chip) + 26;
        g.setColor(Palette.strong(r.verdict));
        g.fillRoundRect(PAD, 18, cw, 32, 10, 10);
        g.setColor(Color.WHITE);
        g.drawString(chip, PAD + 13, 40);
        // Tipo de prueba
        g.setFont(Palette.font(Font.BOLD, 20));
        g.drawString("Tipo de prueba: " + t.title(), PAD + cw + 16, 41);
        g.setFont(Palette.font(Font.PLAIN, 14));
        g.setColor(new Color(0xC9D3E6));
        g.drawString(clip(endpoint, 90) + "   ·   Parámetro: " + clip(r.test.param, 40) + "   ·   Payload: " + clip(ResultStore.printable(r.test.payload), 50), PAD, 74);
        g.drawString("Validación: " + clip(r.validation, 70) + "   ·   " + clip(t.validationType(), 70), PAD, 96);
        g.setColor(Color.WHITE);
        g.drawString(clip("Esperado: " + r.expectedLabel() + "   ·   Obtenido: " + r.reason, 190), PAD, 118);
    }

    private static void panel(Graphics2D g, int x, int y, int w, int h, String title, Layout l, FontMetrics fm, int lineH, List<String> notes) {
        g.setColor(Color.WHITE);
        g.fill(new RoundRectangle2D.Double(x, y, w, h, 14, 14));
        g.setColor(Palette.LINE);
        g.draw(new RoundRectangle2D.Double(x, y, w, h, 14, 14));
        g.setFont(Palette.font(Font.BOLD, 13));
        g.setColor(Palette.INK);
        g.drawString(title, x + 14, y + 22);
        int tx = x + 14, ty0 = y + 34;
        int textRight = x + w - GUTTER;
        g.setColor(new Color(0xF7F8FA));
        g.fillRect(textRight + 4, y + 30, GUTTER - 12, h - 40);

        // Texto
        g.setFont(MONO);
        for (int i = 0; i < l.rows.size(); i++) {
            Row row = l.rows.get(i);
            int by = ty0 + i * lineH + fm.getAscent();
            g.setColor(row.gap() ? Palette.MUTED : Palette.INK);
            g.drawString(row.text(), tx, by);
        }
        // Marcas: recuadro sobre las filas visuales que cubre cada rango
        int calloutY = ty0;
        for (Mark m : l.marks) {
            Rectangle box = null;
            for (int i = 0; i < l.rows.size(); i++) {
                Row row = l.rows.get(i);
                if (row.gap() || row.start() < 0) continue;
                int rs = row.start(), re = row.start() + row.text().length();
                int s = Math.max(m.start(), rs), e = Math.min(m.end(), re);
                if (s >= e && !(m.start() == m.end() && m.start() >= rs && m.start() <= re)) continue;
                int x1 = tx + fm.stringWidth(row.text().substring(0, Math.max(0, s - rs)));
                int x2 = tx + fm.stringWidth(row.text().substring(0, Math.max(0, Math.min(row.text().length(), e - rs))));
                Rectangle rr = new Rectangle(x1 - 4, ty0 + i * lineH + 1, Math.max(10, x2 - x1 + 8), lineH - 6);
                box = box == null ? rr : box.union(rr);
            }
            if (box == null) continue;
            g.setColor(new Color(m.color().getRed(), m.color().getGreen(), m.color().getBlue(), 38));
            g.fillRoundRect(box.x, box.y, box.width, box.height, 8, 8);
            g.setColor(m.color());
            g.setStroke(new BasicStroke(2.6f));
            g.drawRoundRect(box.x, box.y, box.width, box.height, 8, 8);
            // Etiqueta en el margen derecho + flecha
            g.setFont(Palette.font(Font.BOLD, 12));
            List<String> lines = wrap(m.label(), g.getFontMetrics(), GUTTER - 34);
            int lh = g.getFontMetrics().getHeight();
            int bh = lines.size() * lh + 12;
            int ly = Math.max(calloutY, box.y + box.height / 2 - bh / 2);
            int lx = textRight + 14;
            g.setColor(m.color());
            g.fillRoundRect(lx, ly, GUTTER - 30, bh, 10, 10);
            g.setColor(Color.WHITE);
            for (int k = 0; k < lines.size(); k++) g.drawString(lines.get(k), lx + 9, ly + 6 + lh * k + g.getFontMetrics().getAscent());
            arrow(g, lx, ly + bh / 2, textRight + 6, box, m.color());
            calloutY = ly + bh + 10;
            g.setStroke(new BasicStroke(1f));
            g.setFont(MONO);
        }
        // Notas (cabeceras eliminadas, etc.)
        g.setFont(Palette.font(Font.BOLD, 12));
        int ny = y + h - 14 - 24 * (notes.size() - 1);
        for (String n : notes) {
            g.setColor(PAYLOAD);
            g.drawString(n, x + 14, ny);
            ny += 24;
        }
    }

    /**
     * Flecha que no cruza el texto: baja por el margen derecho, recorre el espacio entre filas debajo del recuadro
     * y sube hasta el borde inferior del recuadro.
     */
    private static void arrow(Graphics2D g, int fromX, int fromY, int laneX, Rectangle box, Color c) {
        g.setColor(c);
        g.setStroke(new BasicStroke(2.4f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        int gapY = box.y + box.height + 3;
        int tipX = Math.min(box.x + box.width / 2, laneX - 14);
        Path2D p = new Path2D.Double();
        p.moveTo(fromX, fromY);
        p.lineTo(laneX, fromY);
        p.lineTo(laneX, gapY);
        p.lineTo(tipX, gapY);
        p.lineTo(tipX, box.y + box.height + 1);
        g.draw(p);
        g.fillPolygon(new Polygon(new int[]{tipX, tipX - 5, tipX + 5}, new int[]{box.y + box.height - 1, box.y + box.height + 8, box.y + box.height + 8}, 3));
    }

    private static List<String> wrap(String s, FontMetrics fm, int width) {
        List<String> out = new ArrayList<>();
        StringBuilder line = new StringBuilder();
        for (String w : s.split(" ")) {
            String cand = line.length() == 0 ? w : line + " " + w;
            if (fm.stringWidth(cand) > width && line.length() > 0) { out.add(line.toString()); line = new StringBuilder(w); }
            else line = new StringBuilder(cand);
        }
        if (line.length() > 0) out.add(line.toString());
        return out.size() > 4 ? out.subList(0, 4) : out;
    }
}
