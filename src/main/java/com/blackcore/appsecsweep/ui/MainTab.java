package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import com.blackcore.appsecsweep.core.Engine;
import com.blackcore.appsecsweep.core.Result;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.lang.reflect.InvocationTargetException;
import java.util.EnumMap;
import java.util.concurrent.atomic.AtomicReference;

/** Pestaña principal "AppSec Sweep": encabezado con indicadores + Resumen + Resultados. */
public final class MainTab extends JPanel implements Engine.Sink {

    private final ResultStore store = new ResultStore();
    private final JTabbedPane tabs = new JTabbedPane();
    private final ResultsPanel results;
    private final JProgressBar progress = new JProgressBar();
    private final JLabel status = new JLabel("Listo. Clic derecho sobre cualquier request → AppSec Sweep.");
    private final EnumMap<Result.Verdict, JLabel> chips = new EnumMap<>(Result.Verdict.class);
    private final JComboBox<String> groupFilter = new JComboBox<>();
    private final History history;
    private final FlowsPanel flows;
    private boolean updatingCombo;
    private Runnable onStop = () -> {};
    private volatile int expected;
    private volatile int done;
    private volatile int currentRun;

    public MainTab(MontoyaApi api) {
        super(new BorderLayout());
        history = new History(api);
        flows = new FlowsPanel(api, this::saveFlows);
        store.attach(history);
        results = new ResultsPanel(api, store);
        SummaryPanel summary = new SummaryPanel(api, store, ep -> {
            results.filterEndpoint(ep);
            tabs.setSelectedIndex(2);
        });

        // Encabezado
        JPanel header = new JPanel(new BorderLayout(12, 0));
        header.setBorder(new EmptyBorder(8, 12, 8, 12));
        JLabel title = new JLabel("AppSec Sweep");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 18f));
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        left.add(title);
        for (Result.Verdict v : new Result.Verdict[]{Result.Verdict.FALLA, Result.Verdict.REVISAR, Result.Verdict.CONTROL_OK,
                Result.Verdict.INFO, Result.Verdict.ERROR_ENVIO}) {
            JLabel chip = new JLabel(v.label + "  0");
            chip.setToolTipText("Conteo de la tarjeta activa");
            chip.setOpaque(true);
            chip.setBackground(Palette.strong(v));
            chip.setForeground(Color.WHITE);
            chip.setFont(chip.getFont().deriveFont(Font.BOLD, 12f));
            chip.setBorder(new EmptyBorder(3, 10, 3, 10));
            chips.put(v, chip);
            left.add(chip);
        }
        header.add(left, BorderLayout.WEST);

        // Tarjeta activa (filtro global) y enmascarado
        JPanel center = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        center.add(new JLabel("Tarjeta / HU:"));
        groupFilter.setPrototypeDisplayValue("HU-0000 Nombre de tarjeta bastante largo");
        groupFilter.addActionListener(e -> {
            if (updatingCombo) return;
            int i = groupFilter.getSelectedIndex();
            store.setActiveGroup(i <= 0 ? null : (String) groupFilter.getSelectedItem());
        });
        center.add(groupFilter);
        JCheckBox redact = new JCheckBox("Enmascarar secretos al copiar/exportar", true);
        redact.setToolTipText("Oculta Authorization, cookies, API keys, tokens JWT/JWE y campos como password/token/pin al copiar evidencia, curl, CSV y JSON");
        redact.addActionListener(e -> store.redact = redact.isSelected());
        center.add(redact);
        header.add(center, BorderLayout.CENTER);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        progress.setStringPainted(true);
        progress.setPreferredSize(new Dimension(220, 22));
        progress.setString("Sin corridas");
        right.add(progress);
        JButton stop = new JButton("Detener");
        stop.addActionListener(e -> onStop.run());
        JButton clear = new JButton("Limpiar");
        clear.addActionListener(e -> {
            String g = store.activeGroup();
            String msg = g == null ? "¿Borrar TODO el historial (resultados, tarjetas y alias) de este proyecto?"
                    : "¿Borrar los resultados de la tarjeta \"" + g + "\"?";
            if (JOptionPane.showConfirmDialog(this, msg + "\nNo se puede deshacer.", "AppSec Sweep",
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
            if (g == null) store.clearAll(); else store.deleteGroup(g, true);
        });
        right.add(stop);
        right.add(clear);
        header.add(right, BorderLayout.EAST);

        JPanel top = new JPanel(new BorderLayout());
        top.add(header, BorderLayout.NORTH);
        status.setBorder(new EmptyBorder(0, 14, 6, 14));
        status.setForeground(Palette.MUTED);
        top.add(status, BorderLayout.SOUTH);
        add(top, BorderLayout.NORTH);

        tabs.addTab("Resumen por endpoint", summary);
        tabs.addTab("Análisis por tipo", new AnalysisPanel(api, store, results.actions()));
        tabs.addTab("Resultados", results);
        tabs.addTab("Tarjetas e historial", new HistoryPanel(store, history.folder().toString(), g -> {
            groupFilter.setSelectedItem(g);
            tabs.setSelectedIndex(0);
        }));
        tabs.addTab("Flujos", flows);
        tabs.addTab("Cifrado", new CryptoPanel(store));
        add(tabs, BorderLayout.CENTER);

        store.onChange(this::updateChips);
        store.onChange(this::updateGroups);
        updateGroups();
    }

    public void setOnStop(Runnable r) { this.onStop = r; }

    /** Tarjetas existentes (para el diálogo de configuración). */
    public java.util.List<String> groups() { return store.groups(); }

    public String activeGroup() { return store.activeGroup(); }

    /** Perfiles de cifrado de la pestaña Cifrado. */
    public java.util.List<java.util.Map<String, Object>> cryptoProfiles() { return new java.util.ArrayList<>(store.cryptoProfiles()); }

    /** Carga el historial persistido del proyecto. Devuelve {maxId, maxRun}. */
    public int[] loadHistory() {
        History.Loaded l = history.load();
        int maxId = 0, maxRun = 0;
        for (Result r : l.results()) { maxId = Math.max(maxId, r.id); maxRun = Math.max(maxRun, r.run); }
        String savedFlows = history.loadFlows();
        SwingUtilities.invokeLater(() -> {
            if (savedFlows != null) {
                try { flows.load(com.blackcore.appsecsweep.core.flow.Flow.listFromJson(savedFlows)); } catch (Exception ignored) { }
            }
            store.load(l.results(), l.groups(), l.aliases(), l.cryptoProfiles());
            if (!l.results().isEmpty()) status.setText("Historial cargado" + (l.imported() ? " (importado del proyecto de Burp)" : "") + ": "
                    + l.results().size() + " prueba(s) en " + store.groups().size() + " tarjeta(s) · " + history.folder());
        });
        return new int[]{maxId, maxRun};
    }

    public void shutdown() { saveFlows(); history.shutdown(); }

    private void saveFlows() {
        if (flows != null) history.saveFlows(com.blackcore.appsecsweep.core.flow.Flow.toJson(flows.all()));
    }

    /** Pestaña Flujos (generar, ejecutar, cabecera X-ASW-Flujo). */
    public FlowsPanel flows() { return flows; }

    /** Muestra la pestaña Flujos con los flujos generados. */
    public void showFlows(java.util.List<com.blackcore.appsecsweep.core.flow.Flow> fs) {
        SwingUtilities.invokeLater(() -> {
            flows.addFlows(fs);
            tabs.setSelectedComponent(flows);
        });
    }

    @Override public void flowGenerated(com.blackcore.appsecsweep.core.flow.Flow f) {
        SwingUtilities.invokeLater(() -> flows.addFlows(java.util.List.of(f)));
    }

    private void updateGroups() {
        java.util.List<String> gs = store.groups();
        java.util.List<String> current = new java.util.ArrayList<>();
        for (int i = 1; i < groupFilter.getItemCount(); i++) current.add(groupFilter.getItemAt(i));
        if (current.equals(gs) && groupFilter.getItemCount() > 0) return;
        updatingCombo = true;
        groupFilter.removeAllItems();
        groupFilter.addItem("Todas las tarjetas");
        for (String g : gs) groupFilter.addItem(g);
        if (store.activeGroup() != null) groupFilter.setSelectedItem(store.activeGroup()); else groupFilter.setSelectedIndex(0);
        updatingCombo = false;
    }

    private void updateChips() {
        EnumMap<Result.Verdict, Integer> c = store.counts();
        chips.forEach((v, l) -> l.setText(v.label + "  " + c.get(v)));
    }

    // ---------- Engine.Sink ----------

    @Override public void add(Result r) {
        SwingUtilities.invokeLater(() -> {
            store.add(r);
            if (r.run == currentRun && expected > 0 && r.verdict != Result.Verdict.BASE) {
                done++;
                progress.setValue(Math.min(done, expected));
                progress.setString(done + " / " + expected);
            }
        });
    }

    @Override public void runStarted(int run, String endpoint, int total) {
        SwingUtilities.invokeLater(() -> {
            currentRun = run;
            expected = total;
            done = 0;
            progress.setMaximum(Math.max(1, total));
            progress.setValue(0);
            progress.setString("0 / " + total);
            status.setText("Corrida #" + run + " en curso: " + endpoint);
        });
    }

    @Override public void runFinished(int run, String metrics) {
        SwingUtilities.invokeLater(() -> {
            progress.setValue(progress.getMaximum());
            progress.setString("Terminado");
            status.setText(metrics);
        });
    }

    @Override public String askAesKey(String endpoint, String keyName, String ivName) {
        AtomicReference<String> out = new AtomicReference<>();
        Runnable ask = () -> {
            JPasswordField f = new JPasswordField(48);
            JPanel p = new JPanel(new BorderLayout(0, 8));
            p.add(new JLabel("<html><b>" + endpoint + "</b><br>Se reenviarán los <b>" + keyName + " / " + ivName + "</b> del request capturado "
                    + "(línea base) en todas las pruebas,<br>pero la llave privada del gatekeeper no está cargada para descifrar " + keyName + ".<br>"
                    + "Pega la <b>llave AES</b> de ese request (Base64 o Base64URL; 32 bytes o su texto Base64). No se guarda.<br>"
                    + "Cancelar = usar " + keyName + "/" + ivName + " aleatorios por request.</html>"), BorderLayout.NORTH);
            p.add(f, BorderLayout.CENTER);
            if (JOptionPane.showConfirmDialog(this, p, "AppSec Sweep — llave AES del request capturado", JOptionPane.OK_CANCEL_OPTION,
                    JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) out.set(new String(f.getPassword()));
        };
        try {
            if (SwingUtilities.isEventDispatchThread()) ask.run(); else SwingUtilities.invokeAndWait(ask);
        } catch (InterruptedException | InvocationTargetException e) {
            return null;
        }
        return out.get();
    }

    @Override public String askPlaintext(String endpoint, String captured) {
        AtomicReference<String> out = new AtomicReference<>();
        Runnable ask = () -> {
            JTextArea area = new JTextArea(captured, 16, 70);
            area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            area.setLineWrap(true);
            JPanel p = new JPanel(new BorderLayout(0, 8));
            p.add(new JLabel("<html><b>" + endpoint + "</b><br>El cuerpo está cifrado (JWE) y la llave privada del ambiente no lo descifra "
                    + "(normalmente va cifrado con la llave pública del gatekeeper).<br>Pega el <b>texto plano</b> del request; la extensión lo "
                    + "cifrará en cada prueba con la llave pública configurada.</html>"), BorderLayout.NORTH);
            p.add(new JScrollPane(area), BorderLayout.CENTER);
            if (JOptionPane.showConfirmDialog(this, p, "AppSec Sweep — texto plano del request", JOptionPane.OK_CANCEL_OPTION,
                    JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) out.set(area.getText());
        };
        try {
            if (SwingUtilities.isEventDispatchThread()) ask.run(); else SwingUtilities.invokeAndWait(ask);
        } catch (InterruptedException | InvocationTargetException e) {
            return null;
        }
        return out.get();
    }
}
