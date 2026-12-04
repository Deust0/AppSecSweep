package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result;

import javax.imageio.ImageIO;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.Transferable;
import java.awt.event.KeyEvent;
import java.awt.image.BufferedImage;
import java.util.List;

/**
 * Ventana de evidencia: request y response lado a lado (editores de Burp), con datos de la prueba arriba.
 * Navega entre pruebas (← →), copia la ventana como imagen y envía a Burp2Confluence o Repeater.
 */
final class MessageWindow extends JPanel {

    private JFrame frame;

    private final MontoyaApi api;
    private final ResultStore store;
    private final ToolActions actions;
    private final List<Result> list;
    private int index;

    private final HttpRequestEditor reqEditor;
    private final HttpResponseEditor respEditor;
    private final JTextArea reqPlain = mono();
    private final JTextArea respPlain = mono();
    private final JPanel capture = new JPanel(new BorderLayout());
    private final JLabel chip = new JLabel();
    private final JLabel title = new JLabel();
    private final JLabel sub = new JLabel();
    private final JLabel reason = new JLabel();
    private final JSplitPane split;
    private final JSplitPane plainSplit;
    private final JPanel center = new JPanel(new CardLayout());
    private final JToggleButton showPlain = new JToggleButton("Ver texto plano (cifrado)");
    private final JLabel position = new JLabel();
    private final JCheckBox annotate = new JCheckBox("Recuadros", true);
    private JComponent reqPanel, respPanel, reqPlainPanel, respPlainPanel;
    private Component reqUi, respUi;

    MessageWindow(MontoyaApi api, ResultStore store, ToolActions actions, List<Result> list, int index) {
        super(new BorderLayout());
        this.api = api;
        this.store = store;
        this.actions = actions;
        this.list = list;
        this.index = Math.max(0, Math.min(index, list.size() - 1));
        reqEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        respEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        // Encabezado (entra en la captura)
        JPanel head = new JPanel(new BorderLayout(10, 2));
        head.setBorder(new EmptyBorder(10, 12, 8, 12));
        chip.setOpaque(true);
        chip.setForeground(Color.WHITE);
        chip.setFont(chip.getFont().deriveFont(Font.BOLD, 13f));
        chip.setBorder(new EmptyBorder(4, 12, 4, 12));
        title.setFont(title.getFont().deriveFont(Font.BOLD, 14f));
        sub.setForeground(Palette.MUTED);
        JPanel texts = new JPanel(new GridLayout(0, 1, 0, 2));
        texts.setOpaque(false);
        texts.add(title);
        texts.add(sub);
        texts.add(reason);
        JPanel chipWrap = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        chipWrap.setOpaque(false);
        chipWrap.add(chip);
        head.add(chipWrap, BorderLayout.WEST);
        head.add(texts, BorderLayout.CENTER);
        capture.add(head, BorderLayout.NORTH);

        reqUi = reqEditor.uiComponent();
        respUi = respEditor.uiComponent();
        reqPanel = titled(reqUi, "Request");
        respPanel = titled(respUi, "Response");
        split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqPanel, respPanel);
        split.setResizeWeight(0.5);
        reqPlainPanel = titled(new JScrollPane(reqPlain), "Request en texto plano (antes de cifrar)");
        respPlainPanel = titled(new JScrollPane(respPlain), "Response descifrada");
        plainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqPlainPanel, respPlainPanel);
        plainSplit.setResizeWeight(0.5);
        center.add(split, "raw");
        center.add(plainSplit, "plain");
        capture.add(center, BorderLayout.CENTER);

        // Barra de acciones (fuera de la captura)
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        bar.add(btn("◀ Anterior", () -> go(-1)));
        bar.add(btn("Siguiente ▶", () -> go(1)));
        bar.add(position);
        bar.add(new JSeparator(SwingConstants.VERTICAL));
        JButton b2c = btn("Enviar a Burp2Confluence", () -> actions.sendToBurp2Confluence(List.of(current())));
        b2c.setFont(b2c.getFont().deriveFont(Font.BOLD));
        bar.add(b2c);
        bar.add(btn("Enviar a Repeater", () -> api.repeater().sendToRepeater(current().rr.request(), "ASW #" + current().id)));
        bar.add(btn("Copiar captura", this::copyImage));
        bar.add(btn("Guardar PNG", () -> burpShot(img -> Exporter.save(this, api, "evidencia-" + current().id + ".png", f -> ImageIO.write(img, "png", f)))));
        annotate.setToolTipText("Captura la ventana de Burp y enmarca el payload, la respuesta y la evidencia");
        bar.add(annotate);
        bar.add(btn("Copiar texto", () -> actions.copyEvidence(List.of(current()))));
        JToggleButton vertical = new JToggleButton("Vertical");
        vertical.addActionListener(e -> {
            int o = vertical.isSelected() ? JSplitPane.VERTICAL_SPLIT : JSplitPane.HORIZONTAL_SPLIT;
            split.setOrientation(o);
            plainSplit.setOrientation(o);
        });
        bar.add(vertical);
        showPlain.addActionListener(e -> ((CardLayout) center.getLayout()).show(center, showPlain.isSelected() ? "plain" : "raw"));
        bar.add(showPlain);

        add(capture, BorderLayout.CENTER);
        add(bar, BorderLayout.SOUTH);

        // Teclado: Alt+← / Alt+→ navegan, Esc cierra
        registerKeyboardAction(e -> go(-1), KeyStroke.getKeyStroke(KeyEvent.VK_LEFT, KeyEvent.ALT_DOWN_MASK), JComponent.WHEN_IN_FOCUSED_WINDOW);
        registerKeyboardAction(e -> go(1), KeyStroke.getKeyStroke(KeyEvent.VK_RIGHT, KeyEvent.ALT_DOWN_MASK), JComponent.WHEN_IN_FOCUSED_WINDOW);
        registerKeyboardAction(e -> { if (frame != null) frame.dispose(); }, KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), JComponent.WHEN_IN_FOCUSED_WINDOW);
        show(this.index);
    }

    /** Abre la ventana (no modal) al lado de Burp. */
    static MessageWindow open(MontoyaApi api, ResultStore store, ToolActions actions, List<Result> list, int index) {
        if (list.isEmpty()) return null;
        MessageWindow w = new MessageWindow(api, store, actions, list, index);
        JFrame f = new JFrame();
        w.frame = f;
        f.setContentPane(w);
        f.setSize(1400, 820);
        f.setLocationRelativeTo(api.userInterface().swingUtils().suiteFrame());
        f.setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        w.show(w.index);
        f.setVisible(true);
        return w;
    }

    /** Solo para generar vistas sin pantalla. */
    JComponent captureArea() { return capture; }

    Result current() { return list.get(index); }

    private void go(int d) {
        int n = index + d;
        if (n >= 0 && n < list.size()) show(n);
    }

    void show(int i) {
        index = i;
        Result r = list.get(i);
        chip.setText(r.verdict.label);
        chip.setBackground(Palette.strong(r.verdict));
        title.setText("#" + r.id + " · " + Profile.shortName(r.test.module) + " · " + r.test.param + " = " + ResultStore.printable(r.test.payload));
        sub.setText(store.display(r.endpoint) + "   ·   Tarjeta: " + r.group + "   ·   Corrida #" + r.run + "   ·   HTTP " + r.status
                + "   ·   " + r.length + " bytes   ·   " + r.timeMs + " ms   ·   " + r.validation);
        reason.setText("Esperado: " + r.expectedLabel() + "   ·   Obtenido: " + r.reason);
        try { reqEditor.setSearchExpression(""); } catch (Exception ignored) { }
        if (r.rr != null) {
            reqEditor.setRequest(r.rr.request());
            if (r.rr.response() != null) respEditor.setResponse(r.rr.response());
        }
        boolean hasPlain = r.requestPlain != null || r.responsePlain != null;
        reqPlain.setText(r.requestPlain == null ? "(no aplica)" : r.requestPlain);
        respPlain.setText(r.responsePlain == null ? "(la respuesta no venía cifrada)" : r.responsePlain);
        showPlain.setEnabled(hasPlain);
        if (!hasPlain && showPlain.isSelected()) { showPlain.setSelected(false); ((CardLayout) center.getLayout()).show(center, "raw"); }
        position.setText((i + 1) + " / " + list.size());
        if (frame != null) frame.setTitle("AppSec Sweep — #" + r.id + " " + Profile.shortName(r.test.module) + " — " + r.verdict.label);
    }

    /** Captura del componente (solo para vistas sin pantalla / pruebas). */
    BufferedImage snapshot() {
        BufferedImage img = new BufferedImage(Math.max(1, capture.getWidth()), Math.max(1, capture.getHeight()), BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        capture.printAll(g);
        g.dispose();
        return img;
    }

    /**
     * Captura de pantalla real de la ventana de Burp (con esta ventana encima) y, si "Recuadros" está marcado,
     * recuadros sobre el payload en el request, la línea de estado y la evidencia en la respuesta.
     */
    void burpShot(java.util.function.Consumer<BufferedImage> done) {
        Window burp = api.userInterface().swingUtils().suiteFrame();
        Window self = frame != null ? frame : SwingUtilities.getWindowAncestor(this);
        if (self != null && burp != null && !burp.getBounds().intersects(self.getBounds())) {
            // La evidencia debe verse sobre la ventana de Burp
            self.setLocationRelativeTo(burp);
        }
        prepareHighlights();
        BurpCapture.capture(burp, self, () -> annotate.isSelected() ? boxes() : List.of(), done,
                msg -> JOptionPane.showMessageDialog(this, msg, "AppSec Sweep", JOptionPane.WARNING_MESSAGE));
    }

    private boolean plainShown() { return showPlain.isSelected() && showPlain.isEnabled(); }

    private List<EvidenceText.Mark> reqMarks; private String reqText; private List<String> reqNotes = List.of();
    private List<EvidenceText.Mark> respMarks; private String respText;

    /** Calcula qué señalar y deja que Burp resalte el payload en su editor (búsqueda del editor). */
    private void prepareHighlights() {
        Result r = current();
        boolean plain = plainShown();
        reqText = EvidenceText.requestText(r, plain);
        respText = EvidenceText.responseText(r, plain);
        Result base = store.baselineFor(r);
        reqMarks = new java.util.ArrayList<>();
        reqNotes = new java.util.ArrayList<>();
        EvidenceText.payloadMarks(r, reqText, base == null ? null : EvidenceText.requestText(base, plain), reqMarks, reqNotes);
        respMarks = EvidenceText.responseMarks(r, respText);
        if (!plain && annotate.isSelected() && !reqMarks.isEmpty()) {
            String needle = needle(reqText, reqMarks.get(0));
            if (needle != null && needle.length() >= 2) try { reqEditor.setSearchExpression(needle); } catch (Exception ignored) { }
        }
    }

    private static String needle(String text, EvidenceText.Mark m) {
        if (m.start() < 0 || m.end() > text.length() || m.end() <= m.start()) return null;
        String n = text.substring(m.start(), m.end());
        int nl = n.indexOf('\n');
        return nl > 0 ? n.substring(0, nl) : n;
    }

    /** Recuadros en coordenadas de pantalla; si no se ubica el texto exacto, se enmarca el panel completo. */
    private List<BurpCapture.Box> boxes() {
        boolean plain = plainShown();
        Component reqC = plain ? reqPlain : reqUi;
        Component respC = plain ? respPlain : respUi;
        Result r = current();
        List<BurpCapture.Box> out = new java.util.ArrayList<>();
        Rectangle head = BurpCapture.onScreen(chip.getParent() == null ? null : chip.getParent().getParent());
        if (head != null) out.add(new BurpCapture.Box(head, "Prueba: " + Profile.shortName(r.test.module) + " · " + r.verdict.label, Palette.strong(r.verdict)));

        boolean any = false;
        int n = 0;
        for (EvidenceText.Mark m : reqMarks) {
            if (n++ >= 3) break;
            Rectangle at = BurpCapture.locate(reqC, needle(reqText, m), m.start());
            if (at != null) { out.add(new BurpCapture.Box(at, m.label(), m.color())); any = true; }
        }
        if (!any) {
            Rectangle p = BurpCapture.onScreen(plain ? reqPlainPanel : reqPanel);
            String what = !reqNotes.isEmpty() ? reqNotes.get(0)
                    : "Request · " + r.test.param + " = " + EvidenceText.clip(ResultStore.printable(r.test.payload), 50);
            if (p != null) out.add(new BurpCapture.Box(p, what, EvidenceText.PAYLOAD));
        }
        any = false;
        for (EvidenceText.Mark m : respMarks) {
            Rectangle at = BurpCapture.locate(respC, needle(respText, m), m.start());
            if (at != null) { out.add(new BurpCapture.Box(at, m.label(), m.color())); any = true; }
        }
        if (!any) {
            Rectangle p = BurpCapture.onScreen(plain ? respPlainPanel : respPanel);
            if (p != null) out.add(new BurpCapture.Box(p, "Response · HTTP " + r.status + " · " + r.verdict.label, Palette.strong(r.verdict)));
        }
        return out;
    }

    void copyImage() {
        burpShot(img -> {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new Transferable() {
                @Override public DataFlavor[] getTransferDataFlavors() { return new DataFlavor[]{DataFlavor.imageFlavor}; }
                @Override public boolean isDataFlavorSupported(DataFlavor f) { return DataFlavor.imageFlavor.equals(f); }
                @Override public Object getTransferData(DataFlavor f) { return img; }
            }, null);
            JOptionPane.showMessageDialog(this, "Captura de Burp copiada" + (annotate.isSelected() ? " con recuadros" : "")
                    + ": pégala en el informe con Ctrl+V.", "AppSec Sweep", JOptionPane.INFORMATION_MESSAGE);
        });
    }

    private static JComponent titled(Component c, String t) {
        JPanel p = new JPanel(new BorderLayout());
        JLabel l = new JLabel(" " + t);
        l.setFont(l.getFont().deriveFont(Font.BOLD));
        l.setBorder(new EmptyBorder(4, 4, 4, 4));
        p.add(l, BorderLayout.NORTH);
        p.add(c, BorderLayout.CENTER);
        return p;
    }

    private static JTextArea mono() {
        JTextArea a = new JTextArea();
        a.setEditable(false);
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setLineWrap(true);
        return a;
    }

    private JButton btn(String t, Runnable r) {
        JButton b = new JButton(t);
        b.addActionListener(e -> r.run());
        return b;
    }
}
