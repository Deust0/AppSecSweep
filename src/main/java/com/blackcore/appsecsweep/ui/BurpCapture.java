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
 * Captura de la ventana de evidencia (request | response con los editores de Burp), sin la ventana de atrás,
 * y recuadros dibujados sobre ella: payload, código HTTP y la parte relevante de la respuesta.
 */
final class BurpCapture {
    private BurpCapture() {}

    /** Recuadro a dibujar, en coordenadas del área capturada. */
    record Box(Rectangle screen, String label, Color color) {}

    /**
     * Espera a que los editores terminen de desplazarse/resaltar y captura {@code area} tal como se ve en pantalla.
     * {@code boxes} se calcula justo antes de capturar, en coordenadas de {@code area}. Llamar desde el EDT.
     */
    static void capture(JComponent area, java.util.function.Supplier<List<Box>> boxes,
                        Consumer<BufferedImage> done, Consumer<String> error) {
        Timer t = new Timer(250, e -> {
            try {
                if (area.getWidth() <= 0 || area.getHeight() <= 0) { error.accept("La ventana de evidencia no está visible."); return; }
                BufferedImage shot = new BufferedImage(area.getWidth(), area.getHeight(), BufferedImage.TYPE_INT_RGB);
                Graphics2D g = shot.createGraphics();
                area.printAll(g);
                g.dispose();
                done.accept(draw(shot, new Point(0, 0), boxes.get()));
            } catch (Exception ex) {
                error.accept("No se pudo capturar la ventana: " + ex.getMessage());
            }
        });
        t.setRepeats(false);
        t.start();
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

    /** Componentes de texto visibles dentro del editor (el área del mensaje y, en Burp, también su buscador). */
    static void textComponents(Component root, List<JTextComponent> out) {
        if (root instanceof JTextComponent t && t.isShowing()) out.add(t);
        if (root instanceof Container c) for (Component ch : c.getComponents()) textComponents(ch, out);
    }

    /**
     * Recuadro de {@code needle} dentro del editor, en coordenadas de {@code relativeTo}; desplaza el editor para que se
     * vea. Busca en el componente de texto más grande que lo contenga (ignora el campo de búsqueda del editor).
     * Devuelve null si no se encontró el texto (se enmarca el panel completo).
     */
    static Rectangle locate(Component editor, String needle, int fromIndex, Component relativeTo) {
        if (needle == null || needle.isBlank() || editor == null || !editor.isShowing()) return null;
        List<JTextComponent> ts = new ArrayList<>();
        textComponents(editor, ts);
        ts.sort((x, y) -> Integer.compare(y.getWidth() * y.getHeight(), x.getWidth() * x.getHeight()));
        for (JTextComponent t : ts) {
            if (t instanceof JTextField) continue;
            Rectangle r = locateIn(t, needle, fromIndex, relativeTo);
            if (r != null) return r;
        }
        return null;
    }

    private static Rectangle locateIn(JTextComponent t, String needle, int fromIndex, Component relativeTo) {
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
            if (z.getY() > a.getY()) r = new Rectangle(0, (int) a.getY(), t.getWidth(), (int) (z.getMaxY() - a.getY())); // varias líneas
            r.grow(4, 3);
            t.scrollRectToVisible(r);
            Rectangle on = r.intersection(t.getVisibleRect());
            if (on.isEmpty()) return null;
            return SwingUtilities.convertRectangle(t, on, relativeTo);
        } catch (Exception e) {
            return null;
        }
    }

    /** Recuadro de un componente completo, en coordenadas de {@code relativeTo}. */
    static Rectangle bounds(Component c, Component relativeTo) {
        if (c == null || !c.isShowing()) return null;
        return SwingUtilities.convertRectangle(c.getParent(), c.getBounds(), relativeTo);
    }
}
