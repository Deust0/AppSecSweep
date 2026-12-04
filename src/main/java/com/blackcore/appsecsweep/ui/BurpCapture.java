package com.blackcore.appsecsweep.ui;

import javax.swing.*;
import javax.swing.text.JTextComponent;
import java.awt.*;
import java.awt.geom.Rectangle2D;
import java.awt.image.BufferedImage;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Captura de pantalla REAL de la ventana de Burp (con la ventana de evidencia encima, si está abierta) y recuadros
 * dibujados sobre ella. No se genera una imagen nueva: la evidencia muestra que la prueba se hizo con Burp.
 */
final class BurpCapture {
    private BurpCapture() {}

    /** Recuadro a dibujar, en coordenadas de pantalla. */
    record Box(Rectangle screen, String label, Color color) {}

    /** ¿Se puede capturar la pantalla en este entorno? */
    static boolean available() {
        return !GraphicsEnvironment.isHeadless();
    }

    /**
     * Trae las ventanas al frente, espera a que se pinten y captura la zona que ocupan (Burp + ventana de evidencia).
     * {@code boxes} se calcula justo antes de capturar (después del scroll/resaltado). Llamar desde el EDT.
     */
    static void capture(Window burp, Window evidence, java.util.function.Supplier<List<Box>> boxes,
                        Consumer<BufferedImage> done, Consumer<String> error) {
        if (!available()) { error.accept("No hay pantalla disponible para capturar la ventana de Burp."); return; }
        if (burp instanceof Frame f && (f.getExtendedState() & Frame.ICONIFIED) != 0) f.setExtendedState(f.getExtendedState() & ~Frame.ICONIFIED);
        if (burp != null) burp.toFront();
        if (evidence != null && evidence != burp) { evidence.toFront(); evidence.requestFocus(); }
        Timer t = new Timer(450, e -> {
            try {
                Rectangle area = burp != null && burp.isShowing() ? burp.getBounds() : null;
                if (evidence != null && evidence.isShowing()) area = area == null ? evidence.getBounds() : area.union(evidence.getBounds());
                if (area == null) { error.accept("La ventana de Burp no está visible."); return; }
                area = area.intersection(screenBounds());
                if (area.isEmpty()) { error.accept("La ventana de Burp está fuera de la pantalla."); return; }
                List<Box> bs = new ArrayList<>(boxes.get());
                if (burp != null && burp.isShowing()) {
                    Rectangle top = burpIdentity(burp);
                    if (top != null) bs.add(0, new Box(top, "Burp Suite", new Color(0xE8710A)));
                }
                BufferedImage shot = new Robot().createScreenCapture(area);
                done.accept(draw(shot, area.getLocation(), bs));
            } catch (Exception ex) {
                error.accept("No se pudo capturar la pantalla: " + ex.getMessage());
            }
        });
        t.setRepeats(false);
        t.start();
    }

    /** Barra de título + barra de pestañas de Burp: identifica la herramienta en la captura. */
    private static Rectangle burpIdentity(Window burp) {
        Rectangle b = burp.getBounds();
        int h = burp.getInsets().top;
        if (burp instanceof RootPaneContainer rp && rp.getRootPane().getJMenuBar() != null) h += rp.getRootPane().getJMenuBar().getHeight();
        if (h < 12) h = 34;
        return new Rectangle(b.x + 2, b.y + 2, b.width - 4, h);
    }

    private static Rectangle screenBounds() {
        Rectangle all = new Rectangle();
        for (GraphicsDevice d : GraphicsEnvironment.getLocalGraphicsEnvironment().getScreenDevices())
            all = all.union(d.getDefaultConfiguration().getBounds());
        return all;
    }

    /** Dibuja los recuadros (borde grueso + etiqueta) sobre la captura. */
    static BufferedImage draw(BufferedImage shot, Point origin, List<Box> boxes) {
        BufferedImage img = new BufferedImage(shot.getWidth(), shot.getHeight(), BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.drawImage(shot, 0, 0, null);
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setFont(Palette.font(Font.BOLD, 13));
        FontMetrics fm = g.getFontMetrics();
        Rectangle canvas = new Rectangle(0, 0, img.getWidth(), img.getHeight());
        List<Rectangle> rects = new ArrayList<>();
        for (Box b : boxes) rects.add(new Rectangle(b.screen().x - origin.x, b.screen().y - origin.y, b.screen().width, b.screen().height)
                .intersection(new Rectangle(1, 1, img.getWidth() - 2, img.getHeight() - 2)));
        List<Rectangle> taken = new ArrayList<>();
        for (int k = 0; k < boxes.size(); k++) {
            Box b = boxes.get(k);
            Rectangle r = rects.get(k);
            if (r.isEmpty()) continue;
            g.setColor(b.color());
            g.setStroke(new BasicStroke(3f));
            g.drawRect(r.x, r.y, r.width, r.height);
            if (b.label() == null || b.label().isBlank()) continue;
            String label = EvidenceText.clip(b.label(), 110);
            int lw = fm.stringWidth(label) + 14, lh = fm.getHeight() + 6;
            Rectangle at = labelSpot(shot, canvas, r, lw, lh, rects, taken);
            taken.add(at);
            if (!at.intersects(new Rectangle(r.x - 2, r.y - lh - 2, r.width + 4, r.height + 2 * lh + 4)) || at.y > r.y + r.height + 2 || at.y + lh < r.y - 2) {
                // Etiqueta alejada: línea guía hasta el recuadro
                g.setStroke(new BasicStroke(2f));
                Point from = new Point(Math.max(at.x, Math.min(r.x + r.width / 2, at.x + at.width)), at.y + at.height / 2 < r.y ? at.y + at.height : at.y);
                Point to = new Point(Math.max(r.x, Math.min(from.x, r.x + r.width)), from.y < r.y ? r.y : r.y + r.height);
                g.drawLine(from.x, from.y, to.x, to.y);
            }
            g.fillRect(at.x, at.y, at.width, at.height);
            g.setColor(Color.WHITE);
            g.drawString(label, at.x + 7, at.y + 3 + fm.getAscent());
        }
        g.dispose();
        return img;
    }

    /**
     * Lugar para la etiqueta: el candidato (encima, debajo, a la derecha, más lejos…) que tape menos contenido de la
     * captura (píxeles distintos del fondo) y no pise otros recuadros ni etiquetas.
     */
    static Rectangle labelSpot(BufferedImage shot, Rectangle canvas, Rectangle r, int lw, int lh, List<Rectangle> boxes, List<Rectangle> taken) {
        List<Rectangle> cands = new ArrayList<>();
        if (r.height > 160) { // panel completo: dentro, en su zona vacía
            cands.add(new Rectangle(r.x + r.width - lw - 8, r.y + r.height - lh - 8, lw, lh));
            cands.add(new Rectangle(r.x + r.width - lw - 8, r.y + r.height / 2, lw, lh));
        }
        for (int d = 0; d <= 6; d++) {
            int gap = d * lh;
            cands.add(new Rectangle(r.x, r.y - lh - gap, lw, lh));
            cands.add(new Rectangle(r.x, r.y + r.height + 1 + gap, lw, lh));
            cands.add(new Rectangle(r.x + r.width - lw, r.y - lh - gap, lw, lh));
            cands.add(new Rectangle(r.x + r.width - lw, r.y + r.height + 1 + gap, lw, lh));
        }
        cands.add(new Rectangle(r.x + r.width + 6, r.y + (r.height - lh) / 2, lw, lh));
        cands.add(new Rectangle(r.x - lw - 6, r.y + (r.height - lh) / 2, lw, lh));
        cands.add(new Rectangle(r.x + 3, r.y + 3, lw, lh)); // último recurso: dentro del recuadro
        Rectangle best = null;
        long bestScore = Long.MAX_VALUE;
        for (int i = 0; i < cands.size(); i++) {
            Rectangle c = cands.get(i);
            if (c.x < 0) c.x = 0;
            if (c.x + c.width > canvas.width) c.x = Math.max(0, canvas.width - c.width);
            if (!canvas.contains(c)) continue;
            long score = ink(shot, c) * 10L + i * 4L;
            for (Rectangle o : boxes) if (o != r && o.intersects(c)) score += 200_000;
            boolean inside = r.height > 160 && r.contains(c);
            if (c.intersects(r) && !inside && i < cands.size() - 1) score += 200_000;
            // La línea guía tampoco debería cruzar texto
            int top = Math.min(c.y + c.height, r.y), bottom = Math.max(c.y, r.y + r.height);
            if (!inside && bottom - top > 4 && !c.intersects(new Rectangle(r.x, r.y - c.height - 2, r.width, r.height + 2 * c.height + 4))) {
                int lx = Math.max(r.x, Math.min(c.x + c.width / 2, r.x + r.width));
                lx = Math.max(c.x, Math.min(lx, c.x + c.width));
                Rectangle lane = new Rectangle(Math.max(0, lx - 1), Math.min(c.y + c.height, r.y + r.height), 3,
                        Math.abs((c.y > r.y ? c.y - (r.y + r.height) : r.y - (c.y + c.height))));
                if (canvas.contains(lane) && lane.height > 0) score += ink(shot, lane) * 60L;
            }
            for (Rectangle o : taken) if (o.intersects(c)) score += 400_000;
            if (score < bestScore) { bestScore = score; best = c; }
        }
        return best != null ? best : new Rectangle(Math.max(0, r.x), Math.max(0, r.y), lw, lh);
    }

    /** Píxeles con contenido (distintos del color dominante del área). */
    private static int ink(BufferedImage img, Rectangle c) {
        java.util.Map<Integer, Integer> freq = new java.util.HashMap<>();
        int step = 2, n = 0;
        for (int y = c.y; y < c.y + c.height; y += step)
            for (int x = c.x; x < c.x + c.width; x += step) { freq.merge(img.getRGB(x, y) & 0xF0F0F0, 1, Integer::sum); n++; }
        int dominant = freq.values().stream().max(Integer::compare).orElse(0);
        return n - dominant;
    }

    // ======================================================================
    // Ubicar texto dentro de los editores de Burp
    // ======================================================================

    /** Primer componente de texto visible dentro del editor (Burp usa componentes Swing de texto). */
    static JTextComponent textComponent(Component root) {
        if (root instanceof JTextComponent t && t.isShowing()) return t;
        if (root instanceof Container c)
            for (Component ch : c.getComponents()) {
                JTextComponent t = textComponent(ch);
                if (t != null) return t;
            }
        return null;
    }

    /**
     * Recuadro en pantalla de {@code needle} dentro del editor; desplaza el editor para que se vea.
     * Devuelve null si no se encontró el texto (se usará el recuadro del panel completo).
     */
    static Rectangle locate(Component editor, String needle, int fromIndex) {
        if (needle == null || needle.isBlank() || editor == null || !editor.isShowing()) return null;
        JTextComponent t = textComponent(editor);
        if (t == null) return null;
        try {
            String text = t.getDocument().getText(0, t.getDocument().getLength());
            int i = text.indexOf(needle, Math.max(0, Math.min(fromIndex, text.length())));
            if (i < 0) i = text.indexOf(needle);
            if (i < 0) {
                String trimmed = needle.trim();
                if (trimmed.length() >= 2) { i = text.indexOf(trimmed); needle = trimmed; }
            }
            if (i < 0) return null;
            int end = Math.min(text.length(), i + needle.length());
            Rectangle2D a = t.modelToView2D(i);
            Rectangle2D z = t.modelToView2D(Math.max(i, end));
            if (a == null || z == null) return null;
            Rectangle r = a.getBounds().union(z.getBounds());
            if (z.getY() > a.getY()) r = new Rectangle(0, (int) a.getY(), t.getWidth(), (int) (z.getMaxY() - a.getY())); // ocupa varias líneas
            r.grow(4, 3);
            t.scrollRectToVisible(r);
            Rectangle visible = t.getVisibleRect();
            Rectangle on = r.intersection(visible);
            if (on.isEmpty()) return null;
            Point p = on.getLocation();
            SwingUtilities.convertPointToScreen(p, t);
            return new Rectangle(p.x, p.y, on.width, on.height);
        } catch (Exception e) {
            return null;
        }
    }

    /** Recuadro en pantalla de un componente completo. */
    static Rectangle onScreen(Component c) {
        if (c == null || !c.isShowing()) return null;
        Point p = c.getLocationOnScreen();
        return new Rectangle(p.x, p.y, c.getWidth(), c.getHeight());
    }
}
