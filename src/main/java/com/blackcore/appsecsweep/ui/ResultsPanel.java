package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.util.Json;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;
import java.util.List;

/** Pestaña "Resultados": filtros, tabla con colores y visor request/response/texto plano. */
final class ResultsPanel extends JPanel {

    private final MontoyaApi api;
    private final ResultStore store;
    private final JTable table;
    private final TableRowSorter<ResultStore> sorter;
    private final JComboBox<Object> verdictFilter = new JComboBox<>();
    private final JComboBox<String> moduleFilter = new JComboBox<>();
    private final JTextField textFilter = new JTextField(22);
    private final HttpRequestEditor requestEditor;
    private final HttpResponseEditor responseEditor;
    private final JTextArea plainRequest = mono();
    private final JTextArea plainResponse = mono();
    private final JTextArea detail = mono();
    private final ToolActions actions;

    ResultsPanel(MontoyaApi api, ResultStore store) {
        super(new BorderLayout());
        this.api = api;
        this.store = store;
        this.actions = new ToolActions(api, this, store);
        this.table = new JTable(store);
        this.sorter = new TableRowSorter<>(store);
        requestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        responseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);

        // Filtros
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        verdictFilter.addItem("Todos los resultados");
        for (Result.Verdict v : Result.Verdict.values()) verdictFilter.addItem(v);
        moduleFilter.addItem("Todos los tipos");
        moduleFilter.addItem(Profile.shortName(Profile.M_BASELINE));
        moduleFilter.addItem(Profile.shortName(Profile.M_TECH));
        for (String m : Profile.MODULES.keySet()) moduleFilter.addItem(Profile.shortName(m));
        verdictFilter.addActionListener(e -> applyFilter());
        moduleFilter.addActionListener(e -> applyFilter());
        textFilter.addActionListener(e -> applyFilter());
        textFilter.putClientProperty("JTextField.placeholderText", "Buscar endpoint, parámetro, payload, motivo…");
        bar.add(new JLabel("Resultado:"));
        bar.add(verdictFilter);
        bar.add(new JLabel("Tipo:"));
        bar.add(moduleFilter);
        bar.add(textFilter);
        bar.add(button("Filtrar", this::applyFilter));
        bar.add(button("Quitar filtros", () -> {
            verdictFilter.setSelectedIndex(0);
            moduleFilter.setSelectedIndex(0);
            textFilter.setText("");
            applyFilter();
        }));
        bar.add(new JSeparator(SwingConstants.VERTICAL));
        bar.add(button("Exportar CSV", this::exportCsv));
        bar.add(button("Exportar JSON", this::exportJson));
        add(bar, BorderLayout.NORTH);

        // Tabla
        table.setRowSorter(sorter);
        table.setRowHeight(24);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        table.setFillsViewportHeight(true);
        RowRenderer rr = new RowRenderer();
        table.setDefaultRenderer(Object.class, rr);
        table.setDefaultRenderer(String.class, rr);
        table.setDefaultRenderer(Integer.class, rr);
        table.setDefaultRenderer(Long.class, rr);
        int[] widths = {50, 60, 150, 280, 110, 75, 160, 170, 55, 70, 55, 120, 95, 110, 380, 240, 130, 140};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) showSelected(); });
        // Orden completo por defecto: tarjeta → corrida → endpoint → tipo de prueba → parámetro → #
        sorter.setSortKeys(List.of(new RowSorter.SortKey(2, SortOrder.ASCENDING), new RowSorter.SortKey(1, SortOrder.ASCENDING),
                new RowSorter.SortKey(3, SortOrder.ASCENDING), new RowSorter.SortKey(4, SortOrder.ASCENDING),
                new RowSorter.SortKey(6, SortOrder.ASCENDING), new RowSorter.SortKey(0, SortOrder.ASCENDING)));
        sorter.setMaxSortKeys(6);
        table.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && SwingUtilities.isLeftMouseButton(e) && table.rowAtPoint(e.getPoint()) >= 0) openWindow();
            }
            @Override public void mousePressed(MouseEvent e) { popup(e); }
            @Override public void mouseReleased(MouseEvent e) { popup(e); }
        });

        // Visor
        JTabbedPane viewer = new JTabbedPane();
        viewer.addTab("Request", requestEditor.uiComponent());
        viewer.addTab("Response", responseEditor.uiComponent());
        JSplitPane plain = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, titled(plainRequest, "Request en texto plano (antes de cifrar)"),
                titled(plainResponse, "Response descifrada"));
        plain.setResizeWeight(0.5);
        viewer.addTab("Texto plano (JWE)", plain);
        viewer.addTab("Detalle", new JScrollPane(detail));

        store.onChange(new Runnable() {
            String last = store.activeGroup();
            @Override public void run() {
                if (!java.util.Objects.equals(last, store.activeGroup())) { last = store.activeGroup(); applyFilter(); }
            }
        });
        applyFilter();

        JSplitPane main = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), viewer);
        main.setResizeWeight(0.58);
        add(main, BorderLayout.CENTER);
    }

    void filterEndpoint(String endpoint) {
        textFilter.setText(endpoint);
        applyFilter();
    }

    private JButton button(String t, Runnable r) {
        JButton b = new JButton(t);
        b.addActionListener(e -> r.run());
        return b;
    }

    private static JTextArea mono() {
        JTextArea a = new JTextArea();
        a.setEditable(false);
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setLineWrap(true);
        return a;
    }

    private static JComponent titled(JTextArea a, String title) {
        JScrollPane sp = new JScrollPane(a);
        sp.setBorder(BorderFactory.createTitledBorder(title));
        return sp;
    }

    private void applyFilter() {
        Object v = verdictFilter.getSelectedItem();
        String mod = moduleFilter.getSelectedIndex() <= 0 ? null : (String) moduleFilter.getSelectedItem();
        String text = textFilter.getText().trim().toLowerCase(Locale.ROOT);
        sorter.setRowFilter(new RowFilter<>() {
            @Override public boolean include(Entry<? extends ResultStore, ? extends Integer> entry) {
                Result r = store.get(entry.getIdentifier());
                if (store.activeGroup() != null && !store.activeGroup().equals(r.group)) return false;
                if (v instanceof Result.Verdict vv && r.verdict != vv) return false;
                if (mod != null && !mod.equals(Profile.shortName(r.test.module))) return false;
                if (text.isEmpty()) return true;
                for (int i = 0; i < entry.getValueCount(); i++)
                    if (entry.getStringValue(i).toLowerCase(Locale.ROOT).contains(text)) return true;
                return false;
            }
        });
    }

    private List<Result> selected() {
        List<Result> l = new ArrayList<>();
        for (int row : table.getSelectedRows()) l.add(store.get(table.convertRowIndexToModel(row)));
        return l;
    }

    /** Abre la ventana de evidencia con las filas visibles (en el orden de la tabla) para navegar entre ellas. */
    void openWindow() {
        int sel = table.getSelectedRow();
        if (sel < 0) return;
        List<Result> visible = new ArrayList<>();
        for (int i = 0; i < table.getRowCount(); i++) visible.add(store.get(table.convertRowIndexToModel(i)));
        MessageWindow.open(api, store, actions, visible, sel);
    }

    ToolActions actions() { return actions; }

    private void showSelected() {
        int row = table.getSelectedRow();
        if (row < 0) return;
        Result r = store.get(table.convertRowIndexToModel(row));
        if (r.rr != null) {
            requestEditor.setRequest(r.rr.request());
            if (r.rr.response() != null) responseEditor.setResponse(r.rr.response());
        }
        plainRequest.setText(r.requestPlain == null ? "(sin gatekeeper JWE o request enviado tal cual)" : r.requestPlain);
        plainResponse.setText(r.responsePlain == null ? "(la respuesta no venía cifrada)" : r.responsePlain);
        detail.setText("Resultado: " + r.verdict.label + "\nMotivo: " + r.reason + "\nValidación: " + r.validation
                + "\nTipo de prueba: " + Profile.shortName(r.test.module) + " (" + r.test.module + ")\nUbicación: " + r.test.location
                + "\nParámetro: " + r.test.param + "\nPayload: " + ResultStore.printable(r.test.payload)
                + "\nEsperado: " + r.expectedLabel() + "\nContrato: " + r.contractLabel() + "\nNota: " + r.test.note
                + "\nTarjeta / HU: " + r.group + "\nEndpoint: " + r.endpoint
                + (store.alias(r.endpoint) != null ? "  (alias: " + store.alias(r.endpoint) + ")" : "") + "\nModo: " + r.mode + "\nAmbiente: " + r.environment
                + "\nStatus: " + r.status + "   Longitud: " + r.length + "   Tiempo: " + r.timeMs + " ms");
        detail.setCaretPosition(0);
    }

    private void popup(MouseEvent e) {
        if (!e.isPopupTrigger()) return;
        int row = table.rowAtPoint(e.getPoint());
        if (row >= 0 && !table.isRowSelected(row)) table.setRowSelectionInterval(row, row);
        actions.menu(this::selected, this::filterEndpoint, this::openWindow).show(table, e.getX(), e.getY());
    }

    // ---------- Exportación ----------

    private void exportCsv() {
        Exporter.save(this, api, "appsec-sweep.csv", f -> {
            StringBuilder b = new StringBuilder();
            for (int c = 0; c < store.getColumnCount(); c++) b.append(c > 0 ? "," : "").append(csv(store.getColumnName(c)));
            b.append('\n');
            for (int r = 0; r < store.getRowCount(); r++) {
                Result res = store.get(r);
                if (store.activeGroup() != null && !store.activeGroup().equals(res.group)) continue;
                for (int c = 0; c < store.getColumnCount(); c++) {
                    String v = String.valueOf(store.getValueAt(r, c));
                    b.append(c > 0 ? "," : "").append(csv(store.redact ? com.blackcore.appsecsweep.util.Redactor.redactText(v) : v));
                }
                b.append('\n');
            }
            Files.writeString(f.toPath(), "﻿" + b, StandardCharsets.UTF_8);
        });
    }

    private static String csv(String s) {
        return "\"" + s.replace("\"", "\"\"").replace("\n", " ").replace("\r", " ") + "\"";
    }

    private void exportJson() {
        Exporter.save(this, api, "appsec-sweep.json", f -> {
            Map<String, Object> root = new LinkedHashMap<>();
            Map<String, Object> metrics = new LinkedHashMap<>();
            store.counts().forEach((k, v) -> metrics.put(k.name(), new Json.Num(String.valueOf(v))));
            metrics.put("total", new Json.Num(String.valueOf(store.visible().size())));
            root.put("tarjeta", store.activeGroup() == null ? "Todas" : store.activeGroup());
            root.put("secretosEnmascarados", store.redact);
            root.put("resumen", metrics);
            List<Object> items = new ArrayList<>();
            for (Result r : store.visible()) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("id", new Json.Num(String.valueOf(r.id)));
                m.put("tarjeta", r.group);
                m.put("endpoint", r.endpoint);
                if (store.alias(r.endpoint) != null) m.put("alias", store.alias(r.endpoint));
                m.put("tipoPrueba", r.test.module);
                m.put("validacion", r.validation);
                m.put("ubicacion", r.test.location);
                m.put("parametro", r.test.param);
                m.put("payload", r.test.payload);
                m.put("esperado", r.expectedLabel());
                m.put("contrato", r.contractLabel());
                m.put("status", new Json.Num(String.valueOf(r.status)));
                m.put("resultado", r.verdict.name());
                m.put("motivo", r.reason);
                m.put("modo", r.mode);
                m.put("ambiente", r.environment);
                m.put("request", ToolActions.raw(r.rr, true, store.redact));
                m.put("response", ToolActions.raw(r.rr, false, store.redact));
                if (r.requestPlain != null) m.put("requestTextoPlano", store.redact ? com.blackcore.appsecsweep.util.Redactor.redactText(r.requestPlain) : r.requestPlain);
                if (r.responsePlain != null) m.put("responseTextoPlano", store.redact ? com.blackcore.appsecsweep.util.Redactor.redactText(r.responsePlain) : r.responsePlain);
                items.add(m);
            }
            root.put("pruebas", items);
            Files.writeString(f.toPath(), Json.write(root), StandardCharsets.UTF_8);
        });
    }

    // ---------- Colores ----------

    private final class RowRenderer extends DefaultTableCellRenderer {
        RowRenderer() { setBorder(new EmptyBorder(0, 6, 0, 6)); }

        @Override
        public Component getTableCellRendererComponent(JTable t, Object value, boolean sel, boolean focus, int row, int col) {
            JLabel c = (JLabel) super.getTableCellRendererComponent(t, value, sel, false, row, col);
            c.setBorder(new EmptyBorder(0, 6, 0, 6));
            Result r = store.get(t.convertRowIndexToModel(row));
            c.setHorizontalAlignment(value instanceof Number ? RIGHT : LEFT);
            if (col == ResultStore.COL_RESULT) {
                c.setBackground(Palette.strong(r.verdict));
                c.setForeground(Color.WHITE);
                c.setFont(c.getFont().deriveFont(Font.BOLD));
                c.setHorizontalAlignment(CENTER);
            } else if (!sel) {
                c.setBackground(Palette.soft(r.verdict));
                c.setForeground(Palette.INK);
            }
            return c;
        }
    }

    interface IoAction { void run(File f) throws Exception; }
}
