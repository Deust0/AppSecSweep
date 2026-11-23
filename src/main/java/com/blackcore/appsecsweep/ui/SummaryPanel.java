package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result;

import javax.imageio.ImageIO;
import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.Transferable;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/** Pestaña "Resumen": matriz endpoint × tipo de prueba lista para captura (PNG o portapapeles). */
final class SummaryPanel extends JPanel {

    private final ResultStore store;
    private final JTextField title = new JTextField(32);
    private final JCheckBox hideDiscovery = new JCheckBox("Ocultar descubrimiento de directorios");
    private final JCheckBox onlyFindings = new JCheckBox("Solo endpoints con fallas o por revisar");
    private String title() {
        String t = title.getText();
        return (t == null || t.isBlank()) && store.activeGroup() != null ? store.activeGroup() : t;
    }

    private final SummaryCanvas canvas = new SummaryCanvas();
    private final Timer refresh;
    private SummaryPainter.Data data = SummaryPainter.Data.from(List.of());

    SummaryPanel(MontoyaApi api, ResultStore store, Consumer<String> openEndpoint) {
        super(new BorderLayout());
        this.store = store;

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        bar.add(new JLabel("Título (HU / tarjeta):"));
        title.putClientProperty("JTextField.placeholderText", "Vacío = nombre de la tarjeta activa");
        title.addActionListener(e -> rebuild());
        bar.add(title);
        hideDiscovery.addActionListener(e -> rebuild());
        onlyFindings.addActionListener(e -> rebuild());
        bar.add(hideDiscovery);
        bar.add(onlyFindings);
        JButton copy = new JButton("Copiar imagen");
        copy.addActionListener(e -> {
            BufferedImage img = SummaryPainter.render(data, title(), 2.0);
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new ImageSelection(img), null);
            JOptionPane.showMessageDialog(this, "Imagen copiada: pégala directamente en el informe (Ctrl+V).", "AppSec Sweep", JOptionPane.INFORMATION_MESSAGE);
        });
        JButton png = new JButton("Guardar PNG");
        png.addActionListener(e -> Exporter.save(this, api, "resumen-appsec-sweep.png",
                f -> ImageIO.write(SummaryPainter.render(data, title(), 2.0), "png", f)));
        bar.add(copy);
        bar.add(png);
        add(bar, BorderLayout.NORTH);

        canvas.setToolTipText("Clic en un endpoint para ver sus pruebas en Resultados");
        canvas.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                int first = SummaryPainter.PAD + 64 + 18 + 86 + 24 + 44;
                int idx = (e.getY() - first) / SummaryPainter.ROW_H;
                if (e.getY() >= first && idx >= 0 && idx < data.endpoints.size()) openEndpoint.accept(store.display(data.endpoints.get(idx)));
            }
        });
        JScrollPane sp = new JScrollPane(canvas);
        sp.getVerticalScrollBar().setUnitIncrement(24);
        add(sp, BorderLayout.CENTER);

        refresh = new Timer(700, e -> rebuild());
        refresh.setRepeats(false);
        store.onChange(refresh::restart);
        rebuild();
    }

    private void rebuild() {
        List<Result> rs = new ArrayList<>();
        for (Result r : store.visible()) {
            if (hideDiscovery.isSelected() && Profile.M_DISCOVERY.equals(r.test.module)) continue;
            rs.add(r);
        }
        if (onlyFindings.isSelected()) {
            java.util.Set<String> keep = new java.util.HashSet<>();
            for (Result r : rs) if (r.verdict == Result.Verdict.FALLA || r.verdict == Result.Verdict.REVISAR) keep.add(r.endpoint);
            rs.removeIf(r -> !keep.contains(r.endpoint));
        }
        data = SummaryPainter.Data.from(rs, store::alias);
        Dimension d = SummaryPainter.size(data);
        canvas.setPreferredSize(d);
        canvas.revalidate();
        canvas.repaint();
    }

    private final class SummaryCanvas extends JComponent {
        @Override protected void paintComponent(Graphics g) {
            SummaryPainter.paint((Graphics2D) g.create(), data, title(), SummaryPainter.size(data));
        }
    }

    /** Imagen para el portapapeles. */
    private record ImageSelection(Image image) implements Transferable {
        @Override public DataFlavor[] getTransferDataFlavors() { return new DataFlavor[]{DataFlavor.imageFlavor}; }
        @Override public boolean isDataFlavorSupported(DataFlavor f) { return DataFlavor.imageFlavor.equals(f); }
        @Override public Object getTransferData(DataFlavor f) { return image; }
    }
}
