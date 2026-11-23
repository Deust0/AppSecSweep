package com.blackcore.appsecsweep.ui;

import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.core.Result.Verdict;

import java.awt.*;
import java.awt.image.BufferedImage;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.List;

/**
 * Dibuja el resumen como imagen lista para el informe:
 * encabezado, indicadores, matriz endpoint × tipo de prueba (color = peor resultado) y leyenda.
 */
final class SummaryPainter {
    private SummaryPainter() {}

    static final int ENDPOINT_W = 420;
    static final int COL_W = 132;
    static final int TOTAL_W = 150;
    static final int ROW_H = 46;
    static final int PAD = 28;

    /** Datos agregados. */
    static final class Data {
        final List<String> endpoints = new ArrayList<>();
        final List<String> modules = new ArrayList<>();
        final Map<String, Map<String, EnumMap<Verdict, Integer>>> cells = new HashMap<>();
        final Map<String, EnumMap<Verdict, Integer>> rowTotals = new HashMap<>();
        final Map<String, Set<String>> techByEndpoint = new HashMap<>();
        final Map<String, String> modeByEndpoint = new HashMap<>();
        final Map<String, String> envByEndpoint = new HashMap<>();
        final EnumMap<Verdict, Integer> totals = new EnumMap<>(Verdict.class);
        final Map<String, String> aliases = new HashMap<>();
        int tests;

        static Data from(List<Result> results) { return from(results, k -> null); }

        static Data from(List<Result> results, java.util.function.Function<String, String> alias) {
            Data d = new Data();
            for (Verdict v : Verdict.values()) d.totals.put(v, 0);
            LinkedHashSet<String> mods = new LinkedHashSet<>();
            for (Result r : results) {
                String ep = r.endpoint;
                if (!d.endpoints.contains(ep)) {
                    d.endpoints.add(ep);
                    String a = alias.apply(ep);
                    if (a != null && !a.isBlank()) d.aliases.put(ep, a);
                }
                if (r.mode != null && !"-".equals(r.mode)) d.modeByEndpoint.putIfAbsent(ep, r.mode);
                if (r.environment != null && !"-".equals(r.environment)) d.envByEndpoint.putIfAbsent(ep, r.environment);
                String m = r.test.module;
                if (Profile.M_TECH.equals(m)) {
                    if (!"No identificada".equals(r.test.payload))
                        d.techByEndpoint.computeIfAbsent(ep, k -> new LinkedHashSet<>()).add(r.test.payload);
                    continue;
                }
                if (Profile.M_BASELINE.equals(m)) continue;
                mods.add(m);
                d.cells.computeIfAbsent(ep, k -> new HashMap<>()).computeIfAbsent(m, k -> new EnumMap<>(Verdict.class)).merge(r.verdict, 1, Integer::sum);
                d.rowTotals.computeIfAbsent(ep, k -> new EnumMap<>(Verdict.class)).merge(r.verdict, 1, Integer::sum);
                d.totals.merge(r.verdict, 1, Integer::sum);
                d.tests++;
            }
            for (String m : Profile.MODULES.keySet()) if (mods.contains(m)) d.modules.add(m); // orden estable
            return d;
        }
    }

    static Dimension size(Data d) {
        int w = PAD * 2 + ENDPOINT_W + d.modules.size() * COL_W + TOTAL_W;
        w = Math.max(w, 980);
        int h = PAD + 64 + 18 + 86 + 24 + 52 + Math.max(1, d.endpoints.size()) * ROW_H + ROW_H + 70 + PAD;
        return new Dimension(w, h);
    }

    static BufferedImage render(Data d, String title, double scale) {
        Dimension s = size(d);
        BufferedImage img = new BufferedImage((int) (s.width * scale), (int) (s.height * scale), BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        g.scale(scale, scale);
        paint(g, d, title, s);
        g.dispose();
        return img;
    }

    static void paint(Graphics2D g, Data d, String title, Dimension s) {
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setColor(Palette.PAPER);
        g.fillRect(0, 0, s.width, s.height);

        // Encabezado
        g.setColor(Palette.HEADER_BG);
        g.fillRoundRect(PAD, PAD, s.width - 2 * PAD, 64, 14, 14);
        g.setColor(Color.WHITE);
        g.setFont(Palette.font(Font.BOLD, 20));
        g.drawString("AppSec Sweep — Resumen de pruebas de seguridad", PAD + 20, PAD + 30);
        g.setFont(Palette.font(Font.PLAIN, 13));
        String sub = (title == null || title.isBlank() ? "" : title.trim() + "   ·   ")
                + new SimpleDateFormat("dd/MM/yyyy HH:mm").format(new Date())
                + "   ·   " + d.endpoints.size() + " endpoint(s)   ·   " + d.tests + " pruebas";
        g.setColor(new Color(0xC9D3E6));
        g.drawString(sub, PAD + 20, PAD + 52);

        // Indicadores
        int y = PAD + 64 + 18;
        String[] labels = {"Endpoints", "Pruebas", "Fallas", "Revisar", "Controles OK", "Informativas"};
        int[] values = {d.endpoints.size(), d.tests, d.totals.get(Verdict.FALLA), d.totals.get(Verdict.REVISAR),
                d.totals.get(Verdict.CONTROL_OK), d.totals.get(Verdict.INFO)};
        Color[] colors = {Palette.BLUE, Palette.INK, Palette.RED, Palette.YELLOW, Palette.GREEN, Palette.GRAY};
        int tileW = (s.width - 2 * PAD - 5 * 12) / 6;
        for (int i = 0; i < 6; i++) {
            int x = PAD + i * (tileW + 12);
            g.setColor(new Color(0xF6F8FB));
            g.fillRoundRect(x, y, tileW, 72, 12, 12);
            g.setColor(colors[i]);
            g.fillRoundRect(x, y, 6, 72, 6, 6);
            g.setFont(Palette.font(Font.BOLD, 28));
            g.drawString(String.valueOf(values[i]), x + 20, y + 40);
            g.setColor(Palette.MUTED);
            g.setFont(Palette.font(Font.PLAIN, 13));
            g.drawString(labels[i], x + 20, y + 60);
        }

        // Matriz
        y += 86 + 24;
        int x0 = PAD;
        g.setFont(Palette.font(Font.BOLD, 12));
        g.setColor(Palette.MUTED);
        g.drawString("ENDPOINT", x0 + 8, y + 30);
        for (int i = 0; i < d.modules.size(); i++) {
            int cx = x0 + ENDPOINT_W + i * COL_W;
            drawCentered(g, Profile.shortName(d.modules.get(i)).toUpperCase(Locale.ROOT), cx, COL_W, y + 30);
        }
        drawCentered(g, "TOTAL", x0 + ENDPOINT_W + d.modules.size() * COL_W, TOTAL_W, y + 30);
        y += 44;
        g.setColor(Palette.LINE);
        g.fillRect(x0, y - 4, s.width - 2 * PAD, 2);

        if (d.endpoints.isEmpty()) {
            g.setColor(Palette.MUTED);
            g.setFont(Palette.font(Font.ITALIC, 14));
            g.drawString("Aún no hay resultados. Clic derecho sobre un request → AppSec Sweep.", x0 + 8, y + 28);
        }
        int row = 0;
        for (String ep : d.endpoints) {
            int ry = y + row * ROW_H;
            if (row % 2 == 1) {
                g.setColor(new Color(0xFAFBFD));
                g.fillRect(x0, ry, s.width - 2 * PAD, ROW_H);
            }
            drawEndpoint(g, ep, d, x0 + 8, ry);
            Map<String, EnumMap<Verdict, Integer>> cells = d.cells.getOrDefault(ep, Map.of());
            for (int i = 0; i < d.modules.size(); i++) {
                int cx = x0 + ENDPOINT_W + i * COL_W;
                drawCell(g, cells.get(d.modules.get(i)), cx + 4, ry + 6, COL_W - 8, ROW_H - 12);
            }
            drawCell(g, d.rowTotals.get(ep), x0 + ENDPOINT_W + d.modules.size() * COL_W + 4, ry + 6, TOTAL_W - 8, ROW_H - 12);
            row++;
        }

        // Cobertura por tipo de prueba
        int cy = y + Math.max(1, d.endpoints.size()) * ROW_H + 6;
        g.setColor(Palette.LINE);
        g.fillRect(x0, cy - 4, s.width - 2 * PAD, 2);
        g.setColor(Palette.INK);
        g.setFont(Palette.font(Font.BOLD, 12));
        g.drawString("Endpoints probados por tipo", x0 + 8, cy + 26);
        int realEndpoints = d.endpoints.size();
        for (int i = 0; i < d.modules.size(); i++) {
            String m = d.modules.get(i);
            int n = 0;
            for (String ep : d.endpoints) if (d.cells.getOrDefault(ep, Map.of()).containsKey(m)) n++;
            int cx = x0 + ENDPOINT_W + i * COL_W;
            int bw = COL_W - 24;
            g.setColor(new Color(0xE9EDF3));
            g.fillRoundRect(cx + 12, cy + 26, bw, 8, 8, 8);
            g.setColor(Palette.BLUE);
            g.fillRoundRect(cx + 12, cy + 26, realEndpoints == 0 ? 0 : bw * n / realEndpoints, 8, 8, 8);
            g.setColor(Palette.INK);
            g.setFont(Palette.font(Font.BOLD, 12));
            drawCentered(g, n + " / " + realEndpoints, cx, COL_W, cy + 18);
        }

        // Leyenda
        int ly = cy + ROW_H + 24;
        int lx = x0 + 8;
        g.setFont(Palette.font(Font.PLAIN, 12));
        Object[][] legend = {{Verdict.FALLA, "Falla"}, {Verdict.REVISAR, "Revisar"}, {Verdict.CONTROL_OK, "Control OK (evidencia)"},
                {Verdict.INFO, "Informativo"}, {Verdict.ERROR_ENVIO, "Error de envío"}};
        g.setColor(Palette.MUTED);
        g.drawString("Color de celda = resultado más grave del grupo.  Números = cantidad de pruebas por resultado.", lx, ly);
        ly += 22;
        for (Object[] l : legend) {
            g.setColor(Palette.strong((Verdict) l[0]));
            g.fillOval(lx, ly - 10, 12, 12);
            g.setColor(Palette.INK);
            g.drawString((String) l[1], lx + 18, ly);
            lx += g.getFontMetrics().stringWidth((String) l[1]) + 44;
        }
    }

    private static void drawEndpoint(Graphics2D g, String ep, Data d, int x, int y) {
        String method = ep.contains(" ") ? ep.substring(0, ep.indexOf(' ')) : "";
        String rest = d.aliases.containsKey(ep) ? d.aliases.get(ep) : ep.contains(" ") ? ep.substring(ep.indexOf(' ') + 1) : ep;
        g.setFont(Palette.font(Font.BOLD, 11));
        int mw = Math.max(44, g.getFontMetrics().stringWidth(method) + 14);
        g.setColor(Palette.method(method));
        g.fillRoundRect(x, y + 9, mw, 18, 8, 8);
        g.setColor(Color.WHITE);
        drawCentered(g, method, x, mw, y + 22);
        g.setColor(Palette.INK);
        g.setFont(Palette.font(Font.PLAIN, 13));
        g.drawString(fit(g, rest, ENDPOINT_W - mw - 28), x + mw + 8, y + 23);
        List<String> meta = new ArrayList<>();
        if (d.modeByEndpoint.containsKey(ep)) meta.add(d.modeByEndpoint.get(ep));
        if (d.envByEndpoint.containsKey(ep)) meta.add(d.envByEndpoint.get(ep));
        if (d.techByEndpoint.containsKey(ep)) meta.add(String.join(", ", d.techByEndpoint.get(ep)));
        if (!meta.isEmpty()) {
            g.setColor(Palette.MUTED);
            g.setFont(Palette.font(Font.PLAIN, 11));
            g.drawString(fitEnd(g, String.join("  ·  ", meta), ENDPOINT_W - mw - 28), x + mw + 8, y + 39);
        }
    }

    private static void drawCell(Graphics2D g, EnumMap<Verdict, Integer> c, int x, int y, int w, int h) {
        if (c == null || c.isEmpty()) {
            g.setColor(new Color(0xF2F4F7));
            g.fillRoundRect(x, y, w, h, 10, 10);
            g.setColor(new Color(0xB8BFCC));
            g.setFont(Palette.font(Font.PLAIN, 12));
            drawCentered(g, "—", x, w, y + h / 2 + 5);
            return;
        }
        Verdict worst = null;
        for (Verdict v : c.keySet()) if (worst == null || v.severity > worst.severity) worst = v;
        g.setColor(Palette.soft(worst));
        g.fillRoundRect(x, y, w, h, 10, 10);
        g.setColor(Palette.strong(worst));
        g.fillRoundRect(x, y, 4, h, 4, 4);

        // Conteos: ● n por resultado (de más grave a menos)
        Verdict[] order = {Verdict.FALLA, Verdict.REVISAR, Verdict.ERROR_ENVIO, Verdict.CONTROL_OK, Verdict.INFO};
        g.setFont(Palette.font(Font.BOLD, 12));
        FontMetrics fm = g.getFontMetrics();
        int total = 0;
        List<Verdict> shown = new ArrayList<>();
        for (Verdict v : order) if (c.getOrDefault(v, 0) > 0) { shown.add(v); total += 14 + fm.stringWidth(String.valueOf(c.get(v))) + 8; }
        int cx = x + Math.max(8, (w - total) / 2);
        for (Verdict v : shown) {
            g.setColor(Palette.strong(v));
            g.fillOval(cx, y + h / 2 - 5, 10, 10);
            g.setColor(Palette.INK);
            String n = String.valueOf(c.get(v));
            g.drawString(n, cx + 13, y + h / 2 + 5);
            cx += 14 + fm.stringWidth(n) + 8;
        }
    }

    private static void drawCentered(Graphics2D g, String s, int x, int w, int baseline) {
        int sw = g.getFontMetrics().stringWidth(s);
        g.drawString(s, x + (w - sw) / 2, baseline);
    }

    private static String fitEnd(Graphics2D g, String s, int max) {
        FontMetrics fm = g.getFontMetrics();
        if (fm.stringWidth(s) <= max) return s;
        String t = s;
        while (t.length() > 4 && fm.stringWidth(t + "…") > max) t = t.substring(0, t.length() - 1);
        return t + "…";
    }

    private static String fit(Graphics2D g, String s, int max) {
        FontMetrics fm = g.getFontMetrics();
        if (fm.stringWidth(s) <= max) return s;
        String t = s;
        while (t.length() > 4 && fm.stringWidth("…" + t) > max) t = t.substring(1);
        return "…" + t;
    }
}
