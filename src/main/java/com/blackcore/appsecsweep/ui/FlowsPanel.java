package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import com.blackcore.appsecsweep.core.Environment;
import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.core.flow.Flow;
import com.blackcore.appsecsweep.core.flow.FlowRunner;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.Function;

/**
 * Pestaña "Flujos": secuencias de pasos que comparten variables (al estilo n8n / Postman Flows), para verificar una
 * hipótesis concreta siguiendo el comportamiento del backend. Los flujos se generan desde un request (clic derecho →
 * AppSec Sweep → Generar flujos) o en cada corrida (módulo Flujos), y se editan, ejecutan y guardan aquí.
 * Desde Repeater: la cabecera {@value #RUN_HEADER}: nombre ejecuta el flujo antes del request y reemplaza
 * {{variable}} / $VAR:variable$ con los valores obtenidos (p. ej. un token renovado).
 */
public final class FlowsPanel extends JPanel {

    public static final String RUN_HEADER = "X-ASW-Flujo";

    private final MontoyaApi api;
    private final Runnable persist;
    private Function<HttpRequest, Environment> envFor = r -> null;
    private BiConsumer<Flow, FlowRunner.Run> toAnalysis = (f, r) -> { };

    private final DefaultListModel<Flow> flows = new DefaultListModel<>();
    private final JList<Flow> flowList = new JList<>(flows);
    private final JTextField name = new JTextField(30);
    private final JTextField hypothesis = new JTextField(50);
    private final JTextField host = new JTextField(22);
    private final JSpinner port = new JSpinner(new SpinnerNumberModel(443, 1, 65535, 1));
    private final JCheckBox https = new JCheckBox("HTTPS", true);
    private final DefaultTableModel varsModel = new DefaultTableModel(new Object[]{"Variable", "Valor"}, 0);
    private final StepsModel steps = new StepsModel();
    private final JTable stepsTable = new JTable(steps);

    // Editor del paso
    private final JTextField stepName = new JTextField(30);
    private final JTextArea template = mono();
    private final JCheckBox encrypt = new JCheckBox("Cifrar con el perfil del ambiente (si aplica)", true);
    private final JCheckBox enabled = new JCheckBox("Activo", true);
    private final JSpinner fromStep = new JSpinner(new SpinnerNumberModel(0, 0, 99, 1));
    private final JComboBox<Flow.WireMutation> mutation = new JComboBox<>(Flow.WireMutation.values());
    private final DefaultTableModel extractModel = new DefaultTableModel(new Object[]{"Variable", "Fuente (BODY/HEADER/STATUS/LENGTH)", "Expresión (regex con grupo 1, $.json.path o cabecera)"}, 0);
    private final DefaultTableModel checksModel = new DefaultTableModel(new Object[]{"Condición", "Argumento", "Veredicto si se cumple", "Mensaje"}, 0);
    private final JComboBox<Object> onlyIfKind = new JComboBox<>();
    private final JTextField onlyIfArg = new JTextField(12);

    // Resultado
    private final HttpRequestEditor reqView;
    private final HttpResponseEditor respView;
    private final JTextArea detail = mono();
    private final JLabel status = new JLabel(" ");
    private final Map<Flow, FlowRunner.Run> lastRuns = new IdentityHashMap<>();
    private final AtomicBoolean cancel = new AtomicBoolean();
    private Flow current;
    private int currentStep = -1;
    private boolean loading;

    FlowsPanel(MontoyaApi api, Runnable persist) {
        super(new BorderLayout());
        this.api = api;
        this.persist = persist;
        reqView = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        respView = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        // ---- Izquierda: flujos ----
        JPanel left = new JPanel(new BorderLayout(0, 6));
        left.setBorder(new EmptyBorder(8, 8, 8, 4));
        JLabel lt = new JLabel("<html><b>Flujos</b><br><span style='color:#6B7280'>Clic derecho en un request →<br>AppSec Sweep → Generar flujos</span></html>");
        left.add(lt, BorderLayout.NORTH);
        flowList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        flowList.addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) selectFlow(flowList.getSelectedValue()); });
        flowList.setCellRenderer(new DefaultListCellRenderer() {
            @Override public Component getListCellRendererComponent(JList<?> l, Object v, int i, boolean s, boolean f) {
                JLabel c = (JLabel) super.getListCellRendererComponent(l, v, i, s, f);
                FlowRunner.Run r = lastRuns.get((Flow) v);
                c.setText((r == null ? "○ " : r.verdict().label + " · ") + ((Flow) v).name);
                if (r != null && !s) c.setForeground(Palette.strong(r.verdict()));
                c.setBorder(new EmptyBorder(4, 4, 4, 4));
                return c;
            }
        });
        left.add(new JScrollPane(flowList), BorderLayout.CENTER);
        JPanel lb = new JPanel(new GridLayout(0, 2, 4, 4));
        lb.add(btn("Nuevo", this::newFlow));
        lb.add(btn("Duplicar", this::duplicate));
        lb.add(btn("Eliminar", this::removeFlow));
        lb.add(btn("Limpiar resultados", () -> { lastRuns.clear(); flowList.repaint(); steps.fireTableDataChanged(); }));
        lb.add(btn("Importar…", this::importFlows));
        lb.add(btn("Exportar…", this::exportFlows));
        left.add(lb, BorderLayout.SOUTH);
        left.setPreferredSize(new Dimension(300, 400));

        // ---- Encabezado del flujo ----
        JPanel head = new JPanel(new GridBagLayout());
        head.setBorder(new EmptyBorder(8, 6, 4, 8));
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(2, 4, 2, 4);
        g.anchor = GridBagConstraints.WEST;
        g.gridy = 0; head.add(new JLabel("Nombre"), g); g.gridx = 1; g.weightx = 1; g.fill = GridBagConstraints.HORIZONTAL; head.add(name, g);
        g.gridx = 2; g.weightx = 0; g.fill = GridBagConstraints.NONE; head.add(new JLabel("Host"), g); g.gridx = 3; head.add(host, g);
        g.gridx = 4; head.add(port, g); g.gridx = 5; head.add(https, g);
        g.gridy = 1; g.gridx = 0; head.add(new JLabel("Hipótesis"), g); g.gridx = 1; g.gridwidth = 5; g.fill = GridBagConstraints.HORIZONTAL; head.add(hypothesis, g);
        g.gridwidth = 1;

        JTable varsTable = new JTable(varsModel);
        varsTable.setRowHeight(22);
        JPanel varsPanel = new JPanel(new BorderLayout());
        varsPanel.setBorder(BorderFactory.createTitledBorder("Variables iniciales ({{nombre}} o $VAR:nombre$) · tras cada paso N: {{pasoN.status}}, {{pasoN.length}}, {{pasoN.body}}"));
        varsPanel.add(new JScrollPane(varsTable), BorderLayout.CENTER);
        JPanel vb = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        vb.add(btn("+ Variable", () -> varsModel.addRow(new Object[]{"", ""})));
        vb.add(btn("Quitar", () -> { int r = varsTable.getSelectedRow(); if (r >= 0) varsModel.removeRow(r); }));
        varsPanel.add(vb, BorderLayout.SOUTH);
        varsPanel.setPreferredSize(new Dimension(400, 120));

        // ---- Pasos ----
        stepsTable.setRowHeight(24);
        stepsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        stepsTable.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) selectStep(stepsTable.getSelectedRow()); });
        int[] w = {34, 48, 230, 300, 230, 380};
        for (int i = 0; i < w.length; i++) stepsTable.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        stepsTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean f, int r, int c) {
                Component comp = super.getTableCellRendererComponent(t, v, sel, false, r, c);
                FlowRunner.StepRun sr = steps.run(r);
                if (!sel) {
                    comp.setBackground(sr == null || sr.skipped() ? Color.WHITE : Palette.soft(sr.verdict()));
                    comp.setForeground(Palette.INK);
                }
                return comp;
            }
        });
        JPanel stepBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 4));
        stepBar.add(btn("+ Paso", this::addStep));
        stepBar.add(btn("Duplicar paso", this::duplicateStep));
        stepBar.add(btn("Quitar paso", this::removeStep));
        stepBar.add(btn("↑", () -> moveStep(-1)));
        stepBar.add(btn("↓", () -> moveStep(1)));
        stepBar.add(new JSeparator(SwingConstants.VERTICAL));
        JButton run = btn("▶ Ejecutar flujo", () -> runFlow(0));
        run.setFont(run.getFont().deriveFont(Font.BOLD));
        stepBar.add(run);
        stepBar.add(btn("Ejecutar hasta el paso seleccionado", () -> runFlow(Math.max(1, stepsTable.getSelectedRow() + 1))));
        stepBar.add(btn("Detener", () -> cancel.set(true)));
        stepBar.add(btn("Agregar resultado al análisis", this::sendToAnalysis));
        stepBar.add(btn("Paso a Repeater", this::stepToRepeater));
        JPanel stepsPanel = new JPanel(new BorderLayout());
        stepsPanel.add(stepBar, BorderLayout.NORTH);
        stepsPanel.add(new JScrollPane(stepsTable), BorderLayout.CENTER);

        // ---- Editor del paso ----
        JPanel reqTab = new JPanel(new BorderLayout(0, 4));
        JPanel reqTop = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        reqTop.add(new JLabel("Nombre"));
        reqTop.add(stepName);
        reqTop.add(enabled);
        reqTop.add(encrypt);
        reqTop.add(new JLabel("  Reusar el cable del paso"));
        reqTop.add(fromStep);
        reqTop.add(new JLabel("alteración"));
        reqTop.add(mutation);
        fromStep.setToolTipText("0 = armar el request con la plantilla; N = reenviar (o alterar) el request cifrado que salió en el paso N");
        reqTab.add(reqTop, BorderLayout.NORTH);
        reqTab.add(new JScrollPane(template), BorderLayout.CENTER);
        template.setToolTipText("Request en texto plano (antes de cifrar). Variables: {{nombre}} o $VAR:nombre$. Content-Length se recalcula.");

        JTable exTable = new JTable(extractModel);
        exTable.setRowHeight(22);
        JPanel exTab = tablePanel(exTable, extractModel, new Object[]{"", "BODY", ""});
        JTable chTable = new JTable(checksModel);
        chTable.setRowHeight(22);
        chTable.getColumnModel().getColumn(0).setCellEditor(new DefaultCellEditor(new JComboBox<>(Flow.CheckKind.values())));
        chTable.getColumnModel().getColumn(2).setCellEditor(new DefaultCellEditor(new JComboBox<>(new Result.Verdict[]{
                Result.Verdict.FALLA, Result.Verdict.REVISAR, Result.Verdict.INFO})));
        JPanel chTab = tablePanel(chTable, checksModel, new Object[]{Flow.CheckKind.ACCEPTED, "", Result.Verdict.REVISAR, ""});
        JLabel chHelp = new JLabel("<html><span style='color:#6B7280'>STATUS_IN: 200-299,401 · BODY_MATCH: regex · *_SAME_AS / *_DIFFERENT_FROM: número de paso. "
                + "Si ninguna condición se cumple, el paso queda como Control OK.</span></html>");
        chTab.add(chHelp, BorderLayout.NORTH);
        onlyIfKind.addItem("(siempre)");
        for (Flow.CheckKind k : Flow.CheckKind.values()) onlyIfKind.addItem(k);
        JPanel ifTab = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 8));
        ifTab.add(new JLabel("Ejecutar este paso solo si, sobre el paso anterior, se cumple:"));
        ifTab.add(onlyIfKind);
        ifTab.add(onlyIfArg);

        JTabbedPane editor = new JTabbedPane();
        editor.addTab("Request (plantilla)", reqTab);
        editor.addTab("Extraer variables", exTab);
        editor.addTab("Condiciones y veredicto", chTab);
        editor.addTab("Solo si…", ifTab);

        // ---- Resultado del paso ----
        detail.setEditable(false);
        JTabbedPane result = new JTabbedPane();
        JSplitPane rr = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqView.uiComponent(), respView.uiComponent());
        rr.setResizeWeight(0.5);
        result.addTab("Request enviado | Response", rr);
        result.addTab("Texto plano, variables y log", new JScrollPane(detail));

        JSplitPane stepSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, editor, result);
        stepSplit.setResizeWeight(0.45);
        JSplitPane center = new JSplitPane(JSplitPane.VERTICAL_SPLIT, stepsPanel, stepSplit);
        center.setResizeWeight(0.25);
        JPanel top = new JPanel(new BorderLayout());
        top.add(head, BorderLayout.NORTH);
        top.add(varsPanel, BorderLayout.CENTER);
        JPanel right = new JPanel(new BorderLayout());
        right.add(top, BorderLayout.NORTH);
        right.add(center, BorderLayout.CENTER);
        status.setBorder(new EmptyBorder(4, 10, 6, 10));
        right.add(status, BorderLayout.SOUTH);

        JSplitPane main = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right);
        main.setResizeWeight(0.18);
        add(main, BorderLayout.CENTER);
        enableEditor(false);
    }

    // ======================================================================
    // API para el resto de la extensión
    // ======================================================================

    public void setEnvironmentResolver(Function<HttpRequest, Environment> f) { envFor = f; }

    public void setAnalysisSink(BiConsumer<Flow, FlowRunner.Run> s) { toAnalysis = s; }

    /** Agrega flujos (generados o importados) y selecciona el primero. */
    void addFlows(List<Flow> fs) {
        commit();
        for (Flow f : fs) {
            int same = -1;
            for (int i = 0; i < flows.size(); i++) if (flows.get(i).name.equals(f.name)) same = i;
            if (same >= 0) { if (flows.get(same) == current) current = null; lastRuns.remove(flows.get(same)); flows.set(same, f); }
            else flows.addElement(f);
        }
        if (!fs.isEmpty()) flowList.setSelectedValue(fs.get(0), true);
        persist.run();
    }

    List<Flow> all() {
        commit();
        List<Flow> l = new ArrayList<>();
        for (int i = 0; i < flows.size(); i++) l.add(flows.get(i));
        return l;
    }

    void load(List<Flow> fs) {
        flows.clear();
        for (Flow f : fs) flows.addElement(f);
        if (!fs.isEmpty()) flowList.setSelectedIndex(0);
    }

    /** Flujo por nombre (exacto o prefijo, sin distinguir mayúsculas). */
    Flow byName(String n) {
        String k = n.trim().toLowerCase(Locale.ROOT);
        Flow prefix = null;
        for (int i = 0; i < flows.size(); i++) {
            String fn = flows.get(i).name.toLowerCase(Locale.ROOT);
            if (fn.equals(k)) return flows.get(i);
            if (prefix == null && fn.startsWith(k)) prefix = flows.get(i);
        }
        return prefix;
    }

    /**
     * Cabecera {@value #RUN_HEADER}: ejecuta el flujo antes del request y reemplaza sus variables en él.
     * Devuelve null si el request no trae la cabecera.
     */
    public HttpRequest runBefore(HttpRequest r) {
        String n = r.headerValue(RUN_HEADER);
        if (n == null) return null;
        Flow f;
        try {
            Flow[] h = new Flow[1];
            Runnable find = () -> { Flow x = byName(n); h[0] = x == null ? null : x.copy(); };
            if (SwingUtilities.isEventDispatchThread()) find.run(); else SwingUtilities.invokeAndWait(find);
            f = h[0];
        } catch (Exception e) {
            f = null;
        }
        HttpRequest clean = r.withRemovedHeader(RUN_HEADER);
        if (f == null) {
            api.logging().logToError("[AppSec Sweep] " + RUN_HEADER + ": no existe el flujo \"" + n + "\"");
            return clean;
        }
        FlowRunner.Run run = runner().run(f, 0, () -> false);
        Flow target = f;
        SwingUtilities.invokeLater(() -> { Flow live = byName(n); if (live != null) lastRuns.put(live, run); flowList.repaint(); });
        api.logging().logToOutput("[AppSec Sweep] Flujo \"" + target.name + "\" ejecutado antes del request: " + run.verdict().label + " · " + run.summary());
        String raw = new String(clean.toByteArray().getBytes(), StandardCharsets.UTF_8);
        String sub = FlowRunner.substitute(raw, run.vars(), null);
        if (sub.equals(raw)) return clean;
        HttpRequest out = HttpRequest.httpRequest(clean.httpService(), sub);
        return out.withBody(out.bodyToString());
    }

    // ======================================================================
    // Edición
    // ======================================================================

    private void selectFlow(Flow f) {
        commit();
        current = f;
        currentStep = -1;
        loading = true;
        try {
            enableEditor(f != null);
            if (f == null) { steps.fireTableDataChanged(); return; }
            name.setText(f.name);
            hypothesis.setText(f.hypothesis);
            host.setText(f.host);
            port.setValue(f.port);
            https.setSelected(f.https);
            varsModel.setRowCount(0);
            f.vars.forEach((k, v) -> varsModel.addRow(new Object[]{k, v}));
            steps.fireTableDataChanged();
            FlowRunner.Run r = lastRuns.get(f);
            status.setText(r == null ? (f.description.isEmpty() ? " " : f.description) : "Último resultado: " + r.verdict().label + " · " + r.summary());
        } finally {
            loading = false;
        }
        // Fuera de "loading": así se carga el editor del primer paso
        if (f != null && !f.steps.isEmpty()) { stepsTable.clearSelection(); stepsTable.setRowSelectionInterval(0, 0); }
    }

    private void selectStep(int i) {
        if (loading) return;
        commitStep();
        currentStep = i;
        loading = true;
        try {
            if (current == null || i < 0 || i >= current.steps.size()) { showRun(null); return; }
            Flow.Step s = current.steps.get(i);
            stepName.setText(s.name);
            template.setText(s.request);
            template.setCaretPosition(0);
            encrypt.setSelected(s.encrypt);
            enabled.setSelected(s.enabled);
            fromStep.setValue(s.fromStep);
            mutation.setSelectedItem(s.mutation);
            extractModel.setRowCount(0);
            for (Flow.Extractor e : s.extract) extractModel.addRow(new Object[]{e.var, e.source, e.expr});
            checksModel.setRowCount(0);
            for (Flow.Check c : s.checks) checksModel.addRow(new Object[]{c.kind, c.arg, c.verdict, c.message});
            onlyIfKind.setSelectedIndex(s.onlyIf == null ? 0 : s.onlyIf.kind.ordinal() + 1);
            onlyIfArg.setText(s.onlyIf == null ? "" : s.onlyIf.arg);
            showRun(steps.run(i));
        } finally {
            loading = false;
        }
    }

    /** Guarda en el modelo lo editado en el formulario. */
    private void commit() {
        if (current == null || loading) return;
        commitStep();
        current.name = name.getText().trim().isEmpty() ? "Flujo" : name.getText().trim();
        current.hypothesis = hypothesis.getText().trim();
        current.host = host.getText().trim();
        current.port = (Integer) port.getValue();
        current.https = https.isSelected();
        stopEditing(varsModel);
        current.vars.clear();
        for (int r = 0; r < varsModel.getRowCount(); r++) {
            String k = str(varsModel.getValueAt(r, 0));
            if (!k.isBlank()) current.vars.put(k.trim(), str(varsModel.getValueAt(r, 1)));
        }
        flowList.repaint();
    }

    private void commitStep() {
        if (current == null || loading || currentStep < 0 || currentStep >= current.steps.size()) return;
        Flow.Step s = current.steps.get(currentStep);
        s.name = stepName.getText().trim().isEmpty() ? "Paso " + (currentStep + 1) : stepName.getText().trim();
        s.request = template.getText();
        s.encrypt = encrypt.isSelected();
        s.enabled = enabled.isSelected();
        s.fromStep = (Integer) fromStep.getValue();
        s.mutation = (Flow.WireMutation) mutation.getSelectedItem();
        stopEditing(extractModel);
        s.extract.clear();
        for (int r = 0; r < extractModel.getRowCount(); r++) {
            String v = str(extractModel.getValueAt(r, 0));
            if (!v.isBlank()) s.extract.add(new Flow.Extractor(v.trim(), str(extractModel.getValueAt(r, 1)).trim().toUpperCase(Locale.ROOT), str(extractModel.getValueAt(r, 2))));
        }
        stopEditing(checksModel);
        s.checks.clear();
        for (int r = 0; r < checksModel.getRowCount(); r++) {
            Object k = checksModel.getValueAt(r, 0), v = checksModel.getValueAt(r, 2);
            if (!(k instanceof Flow.CheckKind kind)) continue;
            s.checks.add(new Flow.Check(kind, str(checksModel.getValueAt(r, 1)), v instanceof Result.Verdict vv ? vv : Result.Verdict.REVISAR, str(checksModel.getValueAt(r, 3))));
        }
        s.onlyIf = onlyIfKind.getSelectedItem() instanceof Flow.CheckKind k ? new Flow.Check(k, onlyIfArg.getText().trim(), Result.Verdict.INFO, "") : null;
        steps.fireTableRowsUpdated(currentStep, currentStep);
    }

    private void stopEditing(DefaultTableModel m) {
        for (Component c : getComponentsDeep(this)) if (c instanceof JTable t && t.getModel() == m && t.isEditing()) t.getCellEditor().stopCellEditing();
    }

    private static List<Component> getComponentsDeep(Container root) {
        List<Component> out = new ArrayList<>();
        for (Component c : root.getComponents()) { out.add(c); if (c instanceof Container k) out.addAll(getComponentsDeep(k)); }
        return out;
    }

    private void newFlow() {
        Flow f = new Flow();
        f.name = "Nuevo flujo " + (flows.size() + 1);
        f.steps.add(new Flow.Step("Paso 1", "GET / HTTP/1.1\nHost: ejemplo.qa\n\n"));
        addFlows(List.of(f));
    }

    private void duplicate() {
        if (current == null) return;
        commit();
        Flow c = current.copy();
        c.name = current.name + " (copia)";
        addFlows(List.of(c));
    }

    private void removeFlow() {
        if (current == null) return;
        if (JOptionPane.showConfirmDialog(this, "¿Eliminar el flujo \"" + current.name + "\"?", "AppSec Sweep", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        Flow f = current;
        current = null;
        lastRuns.remove(f);
        flows.removeElement(f);
        persist.run();
    }

    private void addStep() {
        if (current == null) return;
        commit();
        Flow.Step base = currentStep >= 0 && currentStep < current.steps.size() ? current.steps.get(currentStep) : null;
        current.steps.add(new Flow.Step("Paso " + (current.steps.size() + 1), base == null ? "" : base.request));
        steps.fireTableDataChanged();
        stepsTable.setRowSelectionInterval(current.steps.size() - 1, current.steps.size() - 1);
        persist.run();
    }

    private void duplicateStep() {
        if (current == null || currentStep < 0) return;
        commit();
        Flow c = new Flow();
        c.steps.add(current.steps.get(currentStep));
        Flow.Step copy = Flow.fromMap(c.toMap()).steps.get(0);
        copy.name = copy.name + " (copia)";
        current.steps.add(currentStep + 1, copy);
        steps.fireTableDataChanged();
        stepsTable.setRowSelectionInterval(currentStep + 1, currentStep + 1);
        persist.run();
    }

    private void removeStep() {
        if (current == null || currentStep < 0 || currentStep >= current.steps.size()) return;
        int i = currentStep;
        currentStep = -1;
        current.steps.remove(i);
        lastRuns.remove(current);
        steps.fireTableDataChanged();
        persist.run();
    }

    private void moveStep(int d) {
        if (current == null || currentStep < 0) return;
        commit();
        int j = currentStep + d;
        if (j < 0 || j >= current.steps.size()) return;
        Collections.swap(current.steps, currentStep, j);
        lastRuns.remove(current);
        steps.fireTableDataChanged();
        stepsTable.setRowSelectionInterval(j, j);
        persist.run();
    }

    // ======================================================================
    // Ejecución
    // ======================================================================

    private FlowRunner runner() {
        return new FlowRunner(w -> api.http().sendRequest(w), r -> envFor.apply(r));
    }

    private void runFlow(int upTo) {
        if (current == null) return;
        commit();
        persist.run();
        Flow f = current;
        Flow snapshot = f.copy();
        cancel.set(false);
        status.setText("Ejecutando \"" + f.name + "\"…");
        new SwingWorker<FlowRunner.Run, Void>() {
            @Override protected FlowRunner.Run doInBackground() { return runner().run(snapshot, upTo, cancel::get); }
            @Override protected void done() {
                try {
                    FlowRunner.Run r = get();
                    lastRuns.put(f, r);
                    flowList.repaint();
                    if (current == f) {
                        steps.fireTableDataChanged();
                        int sel = Math.max(0, Math.min(f.steps.size() - 1, worstStep(r)));
                        if (!f.steps.isEmpty()) stepsTable.setRowSelectionInterval(sel, sel);
                        status.setText("Resultado: " + r.verdict().label + " · " + r.summary());
                    }
                } catch (Exception e) {
                    status.setText("Error al ejecutar: " + e.getMessage());
                }
            }
        }.execute();
    }

    private static int worstStep(FlowRunner.Run r) {
        int best = 0, sev = -1;
        for (FlowRunner.StepRun s : r.steps()) if (!s.skipped() && s.verdict().severity > sev) { sev = s.verdict().severity; best = s.index() - 1; }
        return best;
    }

    private void showRun(FlowRunner.StepRun r) {
        if (r == null || r.skipped()) {
            detail.setText(r == null ? "(Paso sin ejecutar)" : r.reason());
            return;
        }
        if (r.wire() != null) reqView.setRequest(r.wire());
        if (r.rr() != null && r.rr().response() != null) respView.setResponse(r.rr().response());
        StringBuilder b = new StringBuilder();
        b.append(r.verdict().label).append(" · ").append(r.reason()).append(" · ").append(r.ms()).append(" ms\n\n");
        if (r.plainRequest() != null) b.append("— Request en texto plano —\n").append(r.plainRequest()).append("\n\n");
        if (r.plainResponse() != null) b.append("— Response descifrada —\n").append(CryptoEditors.pretty(r.plainResponse())).append("\n\n");
        if (!r.notes().isEmpty()) b.append("— Notas —\n").append(String.join("\n", r.notes())).append("\n\n");
        b.append("— Variables —\n");
        r.vars().entrySet().stream().filter(e -> !e.getKey().endsWith(".body")).sorted(Map.Entry.comparingByKey())
                .forEach(e -> b.append(e.getKey()).append(" = ").append(e.getValue().length() > 200 ? e.getValue().substring(0, 200) + "…" : e.getValue()).append('\n'));
        if (r.log() != null && !r.log().isBlank()) b.append("\n— Proceso criptográfico —\n").append(r.log());
        detail.setText(b.toString());
        detail.setCaretPosition(0);
    }

    private void sendToAnalysis() {
        if (current == null) return;
        FlowRunner.Run r = lastRuns.get(current);
        if (r == null) { JOptionPane.showMessageDialog(this, "Ejecuta el flujo primero.", "AppSec Sweep", JOptionPane.INFORMATION_MESSAGE); return; }
        toAnalysis.accept(current, r);
        status.setText("Resultado agregado al análisis de la tarjeta activa (módulo Flujos).");
    }

    private void stepToRepeater() {
        if (current == null || currentStep < 0) return;
        FlowRunner.StepRun r = steps.run(currentStep);
        if (r != null && r.wire() != null) api.repeater().sendToRepeater(r.wire(), "ASW flujo: " + r.name());
        else status.setText("Ejecuta el paso primero (o usa la cabecera " + RUN_HEADER + " desde Repeater).");
    }

    // ======================================================================
    // Importar / exportar
    // ======================================================================

    private void exportFlows() {
        commit();
        Exporter.save(this, api, "flujos-appsec-sweep.json", f -> Files.writeString(f.toPath(), Flow.toJson(all()), StandardCharsets.UTF_8));
    }

    private void importFlows() {
        JFileChooser fc = new JFileChooser();
        if (fc.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            addFlows(Flow.listFromJson(Files.readString(fc.getSelectedFile().toPath(), StandardCharsets.UTF_8)));
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "No se pudo importar: " + e.getMessage(), "AppSec Sweep", JOptionPane.ERROR_MESSAGE);
        }
    }

    // ======================================================================

    private void enableEditor(boolean on) {
        for (JComponent c : new JComponent[]{name, hypothesis, host, port, https, stepName, template, encrypt, enabled, fromStep, mutation})
            c.setEnabled(on);
    }

    private final class StepsModel extends AbstractTableModel {
        final String[] cols = {"#", "Activo", "Paso", "Request / cable", "Condiciones", "Último resultado"};
        @Override public int getRowCount() { return current == null ? 0 : current.steps.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }

        FlowRunner.StepRun run(int i) {
            FlowRunner.Run r = current == null ? null : lastRuns.get(current);
            return r == null || i < 0 || i >= r.steps().size() ? null : r.steps().get(i);
        }

        @Override public Object getValueAt(int r, int c) {
            Flow.Step s = current.steps.get(r);
            FlowRunner.StepRun sr = run(r);
            return switch (c) {
                case 0 -> r + 1;
                case 1 -> s.enabled ? "✔" : "—";
                case 2 -> s.name + (s.onlyIf != null ? "  (solo si " + s.onlyIf.kind + (s.onlyIf.arg.isEmpty() ? "" : " " + s.onlyIf.arg) + ")" : "");
                case 3 -> s.firstLine();
                case 4 -> s.checks.isEmpty() ? "(referencia)" : String.join(" · ", s.checks.stream().map(Flow.Check::toString).toList());
                default -> sr == null ? "" : sr.skipped() ? "omitido" : (sr.status() == 0 ? "" : "HTTP " + sr.status() + " · ") + sr.verdict().label + " · " + sr.reason();
            };
        }
    }

    private static JPanel tablePanel(JTable t, DefaultTableModel m, Object[] emptyRow) {
        JPanel p = new JPanel(new BorderLayout());
        p.add(new JScrollPane(t), BorderLayout.CENTER);
        JPanel b = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        JButton add = new JButton("+ Agregar");
        add.addActionListener(e -> m.addRow(emptyRow.clone()));
        JButton del = new JButton("Quitar");
        del.addActionListener(e -> { int r = t.getSelectedRow(); if (r >= 0) m.removeRow(r); });
        b.add(add);
        b.add(del);
        p.add(b, BorderLayout.SOUTH);
        return p;
    }

    private static JTextArea mono() {
        JTextArea a = new JTextArea();
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setLineWrap(true);
        return a;
    }

    private JButton btn(String t, Runnable r) {
        JButton b = new JButton(t);
        b.addActionListener(e -> r.run());
        return b;
    }

    private static String str(Object o) { return o == null ? "" : String.valueOf(o); }

}
