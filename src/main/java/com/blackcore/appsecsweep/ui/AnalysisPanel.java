package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import com.blackcore.appsecsweep.core.Analysis;
import com.blackcore.appsecsweep.core.Narratives;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.tree.*;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.List;

/**
 * Pestaña "Análisis por tipo": Tarjeta → Corrida → Endpoint → Tipo de prueba → Respuesta obtenida.
 * Cada grupo reúne las pruebas del mismo tipo que recibieron la misma respuesta y muestra el detalle redactado
 * (descripción, validación, qué se probó, respuesta, por qué no/sí es vulnerable, impacto y recomendación).
 */
final class AnalysisPanel extends JPanel {

    /** Nodo del árbol: nivel, texto y los grupos que contiene. */
    record Node(String level, String text, String key, List<Analysis.Group> groups) {
        @Override public String toString() { return text; }
        EnumMap<Result.Verdict, Integer> counts() {
            EnumMap<Result.Verdict, Integer> m = new EnumMap<>(Result.Verdict.class);
            for (Analysis.Group g : groups) m.merge(g.verdict, g.items.size(), Integer::sum);
            return m;
        }
        Result.Verdict worst() {
            return groups.stream().map(g -> g.verdict).max(Comparator.comparingInt(v -> v.severity)).orElse(Result.Verdict.INFO);
        }
    }

    private final MontoyaApi api;
    private final ResultStore store;
    private final ToolActions actions;
    private DefaultMutableTreeNode root = new DefaultMutableTreeNode(new Node("root", "Análisis", "root", List.of()));
    private final DefaultTreeModel model = new DefaultTreeModel(root);
    private final JCheckBox lastRunOnly = new JCheckBox("Solo la última corrida de cada tarjeta");
    /** Hubo cambios mientras la pestaña no se veía: se reconstruye al mostrarse. */
    private boolean dirty;
    private final JTree tree = new JTree(model);
    private final JEditorPane detail = new JEditorPane("text/html", "");
    private final ItemsModel items = new ItemsModel();
    private final JTable itemsTable = new JTable(items);
    private final javax.swing.Timer refresh;
    private Node selected;

    AnalysisPanel(MontoyaApi api, ResultStore store, ToolActions actions) {
        super(new BorderLayout());
        this.api = api;
        this.store = store;
        this.actions = actions;

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        bar.add(btn("Ver request / response", this::openWindow));
        JButton b2c = btn("Enviar a Burp2Confluence", this::sendB2C);
        b2c.setFont(b2c.getFont().deriveFont(Font.BOLD));
        bar.add(b2c);
        bar.add(btn("Copiar detalle (Markdown)", this::copyDetail));
        bar.add(btn("Exportar informe…", this::exportReport));
        bar.add(btn("Expandir todo", () -> { for (int i = 0; i < tree.getRowCount(); i++) tree.expandRow(i); }));
        JButton del = btn("Eliminar…", this::deleteSelected);
        del.setForeground(Palette.RED);
        del.setToolTipText("Elimina la tarjeta, la corrida o el endpoint seleccionado en el árbol (tecla Supr)");
        bar.add(del);
        lastRunOnly.setToolTipText("Oculta las corridas anteriores para reducir el ruido");
        lastRunOnly.addActionListener(e -> rebuild());
        bar.add(lastRunOnly);
        JLabel hint = new JLabel("  Las pruebas del mismo tipo con la misma respuesta se agrupan. Doble clic en una prueba para ver request y response.");
        hint.setForeground(Palette.MUTED);
        bar.add(hint);
        add(bar, BorderLayout.NORTH);

        tree.setRowHeight(22);
        tree.setRootVisible(false);
        tree.setShowsRootHandles(true);
        tree.getSelectionModel().setSelectionMode(TreeSelectionModel.SINGLE_TREE_SELECTION);
        tree.setCellRenderer(new DefaultTreeCellRenderer() {
            @Override public Component getTreeCellRendererComponent(JTree t, Object v, boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                JLabel l = (JLabel) super.getTreeCellRendererComponent(t, v, sel, exp, leaf, row, focus);
                if (((DefaultMutableTreeNode) v).getUserObject() instanceof Node n && !n.level().equals("root")) {
                    l.setIcon(new Dot(Palette.strong(n.worst())));
                    l.setFont(l.getFont().deriveFont(n.level().equals("group") ? Font.PLAIN : Font.BOLD));
                }
                return l;
            }
        });
        tree.addTreeSelectionListener(e -> onSelect());
        tree.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { treePopup(e); }
            @Override public void mouseReleased(MouseEvent e) { treePopup(e); }
        });
        tree.registerKeyboardAction(e -> deleteSelected(), KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_DELETE, 0), JComponent.WHEN_FOCUSED);
        // Si hubo cambios con la pestaña oculta, se reconstruye al mostrarse (el árbol calcula sus filas ya visible)
        addHierarchyListener(e -> {
            if ((e.getChangeFlags() & java.awt.event.HierarchyEvent.SHOWING_CHANGED) != 0 && isShowing() && dirty) rebuild();
        });

        detail.setEditable(false);
        itemsTable.setRowHeight(22);
        itemsTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);
        int[] w = {50, 140, 160, 220, 55, 100, 420};
        for (int i = 0; i < w.length; i++) itemsTable.getColumnModel().getColumn(i).setPreferredWidth(w[i]);
        itemsTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean f, int r, int c) {
                Component comp = super.getTableCellRendererComponent(t, v, sel, false, r, c);
                if (!sel) { comp.setBackground(Palette.soft(items.get(r).verdict)); comp.setForeground(Palette.INK); }
                return comp;
            }
        });
        itemsTable.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) { if (e.getClickCount() == 2) openWindow(); }
            @Override public void mousePressed(MouseEvent e) { popup(e); }
            @Override public void mouseReleased(MouseEvent e) { popup(e); }
        });

        JSplitPane right = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(detail), new JScrollPane(itemsTable));
        right.setResizeWeight(0.62);
        JScrollPane ts = new JScrollPane(tree);
        ts.setBorder(new EmptyBorder(0, 6, 6, 0));
        JSplitPane main = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, ts, right);
        main.setResizeWeight(0.34);
        add(main, BorderLayout.CENTER);

        refresh = new javax.swing.Timer(900, e -> rebuild());
        refresh.setRepeats(false);
        store.onChange(refresh::restart);
        rebuild();
    }

    // ---------- Árbol ----------

    void rebuild() {
        if (!isShowing()) { dirty = true; return; }
        dirty = false;
        String selKey = selected == null ? null : selected.key();
        Set<String> expanded = new HashSet<>();
        for (int i = 0; i < tree.getRowCount(); i++) {
            TreePath p = tree.getPathForRow(i);
            if (tree.isExpanded(p) && ((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject() instanceof Node n) expanded.add(n.key());
        }
        List<Result> vis = store.visible();
        if (lastRunOnly.isSelected()) {
            Map<String, Integer> last = new HashMap<>();
            for (Result r : vis) last.merge(r.group, r.run, Math::max);
            vis = vis.stream().filter(r -> last.get(r.group) == r.run).toList();
        }
        List<Analysis.Group> all = Analysis.group(vis);
        // Raíz nueva: el árbol recalcula todas sus filas (evita filas encimadas tras recargar el historial)
        root = new DefaultMutableTreeNode(new Node("root", "Análisis", "root", List.of()));
        Map<String, DefaultMutableTreeNode> nodes = new LinkedHashMap<>();
        Map<String, List<Analysis.Group>> buckets = new LinkedHashMap<>();
        for (Analysis.Group g : all) {
            String k1 = "t|" + g.tarjeta;
            String k2 = k1 + "|r" + g.run;
            String k3 = k2 + "|" + g.endpoint;
            String k4 = k3 + "|" + g.module;
            for (String k : List.of(k1, k2, k3, k4)) buckets.computeIfAbsent(k, x -> new ArrayList<>()).add(g);
        }
        for (Analysis.Group g : all) {
            String k1 = "t|" + g.tarjeta, k2 = k1 + "|r" + g.run, k3 = k2 + "|" + g.endpoint, k4 = k3 + "|" + g.module;
            DefaultMutableTreeNode n1 = nodes.computeIfAbsent(k1, k -> add(root, new Node("card", g.tarjeta + counts(buckets.get(k)), k, buckets.get(k))));
            DefaultMutableTreeNode n2 = nodes.computeIfAbsent(k2, k -> add(n1, new Node("run", "Corrida #" + g.run + date(buckets.get(k)) + counts(buckets.get(k)), k, buckets.get(k))));
            DefaultMutableTreeNode n3 = nodes.computeIfAbsent(k3, k -> add(n2, new Node("endpoint", store.display(g.endpoint) + counts(buckets.get(k)), k, buckets.get(k))));
            DefaultMutableTreeNode n4 = nodes.computeIfAbsent(k4, k -> add(n3, new Node("module", Profile.shortName(g.module) + counts(buckets.get(k)), k, buckets.get(k))));
            String k5 = k4 + "|" + g.verdict + "|" + g.signature;
            add(n4, new Node("group", g.label() + (g.snippet.isEmpty() ? "" : " — " + shorten(g.snippet, 70)), k5, List.of(g)));
        }
        model.setRoot(root);
        TreePath toSelect = null;
        for (int i = 0; i < tree.getRowCount(); i++) {
            TreePath p = tree.getPathForRow(i);
            Node n = (Node) ((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject();
            if (expanded.contains(n.key()) || (expanded.isEmpty() && !n.level().equals("module"))) tree.expandPath(p);
        }
        for (int i = 0; i < tree.getRowCount(); i++) {
            TreePath p = tree.getPathForRow(i);
            Node n = (Node) ((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject();
            if (n.key().equals(selKey)) toSelect = p;
        }
        if (toSelect != null) tree.setSelectionPath(toSelect);
        else detail.setText("<html><body style='font-family:sans-serif;margin:10px;color:#6B7280'>"
                + (all.isEmpty() ? "Aún no hay pruebas en la tarjeta activa." : "Selecciona un nodo del árbol para ver su detalle. Clic derecho: eliminar tarjeta, corrida o endpoint.")
                + "</body></html>");
        tree.revalidate();
        tree.repaint();
    }

    // ---------- Eliminar tarjeta / corrida / endpoint ----------

    private void treePopup(MouseEvent e) {
        if (!e.isPopupTrigger()) return;
        TreePath p = tree.getPathForLocation(e.getX(), e.getY());
        if (p == null) return;
        tree.setSelectionPath(p);
        Node n = (Node) ((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject();
        JPopupMenu m = new JPopupMenu();
        Analysis.Group g = n.groups().isEmpty() ? null : n.groups().get(0);
        if (g != null) {
            JMenuItem card = new JMenuItem("Eliminar la tarjeta \"" + g.tarjeta + "\" (todas sus corridas)");
            card.addActionListener(a -> deleteNode("card", g));
            m.add(card);
            if (!n.level().equals("card")) {
                JMenuItem run = new JMenuItem("Eliminar la corrida #" + g.run);
                run.addActionListener(a -> deleteNode("run", g));
                m.add(run);
            }
            if (n.level().equals("endpoint") || n.level().equals("module") || n.level().equals("group")) {
                JMenuItem ep = new JMenuItem("Eliminar " + store.display(g.endpoint) + " de la corrida #" + g.run);
                ep.addActionListener(a -> deleteNode("endpoint", g));
                m.add(ep);
            }
        }
        m.show(tree, e.getX(), e.getY());
    }

    private void deleteSelected() {
        TreePath p = tree.getSelectionPath();
        if (p == null || !(((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject() instanceof Node n) || n.groups().isEmpty()) {
            info("Selecciona en el árbol una tarjeta, una corrida o un endpoint.");
            return;
        }
        Analysis.Group g = n.groups().get(0);
        deleteNode(switch (n.level()) { case "card" -> "card"; case "run" -> "run"; default -> "endpoint"; }, g);
    }

    private void deleteNode(String level, Analysis.Group g) {
        java.util.function.Predicate<Result> which = switch (level) {
            case "card" -> r -> g.tarjeta.equals(r.group);
            case "run" -> r -> g.tarjeta.equals(r.group) && r.run == g.run;
            default -> r -> g.tarjeta.equals(r.group) && r.run == g.run && Objects.equals(r.endpoint, g.endpoint);
        };
        long n = store.all().stream().filter(which).count();
        String what = switch (level) {
            case "card" -> "la tarjeta \"" + g.tarjeta + "\" (todas sus corridas)";
            case "run" -> "la corrida #" + g.run + " de \"" + g.tarjeta + "\"";
            default -> store.display(g.endpoint) + " de la corrida #" + g.run;
        };
        if (JOptionPane.showConfirmDialog(this, "<html>Se eliminará " + Analysis.esc(what) + ": <b>" + n + "</b> prueba(s), también del historial local.<br>No se puede deshacer.</html>",
                "Eliminar", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
        selected = null;
        if (level.equals("card")) store.deleteGroup(g.tarjeta, true); else store.delete(which);
    }

    private static DefaultMutableTreeNode add(DefaultMutableTreeNode parent, Node n) {
        DefaultMutableTreeNode c = new DefaultMutableTreeNode(n);
        parent.add(c);
        return c;
    }

    private static String counts(List<Analysis.Group> gs) {
        int f = 0, rv = 0, ok = 0, total = 0;
        for (Analysis.Group g : gs) {
            total += g.items.size();
            if (g.verdict == Result.Verdict.FALLA) f += g.items.size();
            else if (g.verdict == Result.Verdict.REVISAR) rv += g.items.size();
            else if (g.verdict == Result.Verdict.CONTROL_OK) ok += g.items.size();
        }
        return "   [" + total + " · ✖" + f + " ⚠" + rv + " ✔" + ok + "]";
    }

    private static String date(List<Analysis.Group> gs) {
        long ts = gs.stream().mapToLong(Analysis.Group::firstTs).filter(t -> t > 0).min().orElse(0);
        return ts == 0 ? "" : " · " + new SimpleDateFormat("dd/MM/yyyy HH:mm").format(new Date(ts));
    }

    private static String shorten(String s, int n) { return s.length() > n ? s.substring(0, n) + "…" : s; }

    // ---------- Detalle ----------

    private void onSelect() {
        TreePath p = tree.getSelectionPath();
        if (p == null || !(((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject() instanceof Node n)) return;
        selected = n;
        List<Result> rs = new ArrayList<>();
        for (Analysis.Group g : n.groups()) rs.addAll(g.items);
        items.set(rs);
        detail.setText(switch (n.level()) {
            case "group" -> Analysis.html(n.groups().get(0), store::display);
            case "module" -> mdToHtml(Analysis.moduleSummary(n.groups(), store::display));
            default -> overview(n);
        });
        detail.setCaretPosition(0);
    }

    private String overview(Node n) {
        StringBuilder b = new StringBuilder("<html><body style='font-family:sans-serif;font-size:11px;margin:8px'>");
        b.append("<div style='font-size:14px;font-weight:bold'>").append(esc(n.text().replaceAll("\\s+\\[.*$", ""))).append("</div><br>");
        EnumMap<Result.Verdict, Integer> c = n.counts();
        b.append("<b>").append(c.values().stream().mapToInt(Integer::intValue).sum()).append("</b> pruebas · ")
                .append("<span style='color:#D64545'><b>").append(c.getOrDefault(Result.Verdict.FALLA, 0)).append("</b> fallas</span> · ")
                .append("<span style='color:#B07D00'><b>").append(c.getOrDefault(Result.Verdict.REVISAR, 0)).append("</b> por revisar</span> · ")
                .append("<span style='color:#2E9E5B'><b>").append(c.getOrDefault(Result.Verdict.CONTROL_OK, 0)).append("</b> controles OK</span><br><br>");
        Map<String, EnumMap<Result.Verdict, Integer>> byModule = new LinkedHashMap<>();
        for (Analysis.Group g : n.groups()) byModule.computeIfAbsent(g.module, k -> new EnumMap<>(Result.Verdict.class)).merge(g.verdict, g.items.size(), Integer::sum);
        b.append("<table cellpadding='4' style='font-size:11px'><tr><th align='left'>Tipo de prueba</th><th>Pruebas</th><th>✖</th><th>⚠</th><th>✔</th><th align='left'>Conclusión</th></tr>");
        for (Map.Entry<String, EnumMap<Result.Verdict, Integer>> e : byModule.entrySet()) {
            EnumMap<Result.Verdict, Integer> m = e.getValue();
            int f = m.getOrDefault(Result.Verdict.FALLA, 0), r = m.getOrDefault(Result.Verdict.REVISAR, 0);
            String concl = f > 0 ? "<span style='color:#D64545'>Vulnerable</span>" : r > 0 ? "<span style='color:#B07D00'>Por confirmar</span>" : "<span style='color:#2E9E5B'>No vulnerable</span>";
            b.append("<tr><td>").append(esc(Narratives.of(e.getKey()).title())).append("</td><td align='center'>").append(m.values().stream().mapToInt(Integer::intValue).sum())
                    .append("</td><td align='center'>").append(f).append("</td><td align='center'>").append(r).append("</td><td align='center'>")
                    .append(m.getOrDefault(Result.Verdict.CONTROL_OK, 0)).append("</td><td>").append(concl).append("</td></tr>");
        }
        b.append("</table><br><span style='color:#6B7280'>Expande cada tipo de prueba para ver cómo se agruparon las respuestas y el detalle de cada grupo.</span>");
        return b.append("</body></html>").toString();
    }

    private static String mdToHtml(String md) {
        StringBuilder b = new StringBuilder("<html><body style='font-family:sans-serif;font-size:11px;margin:8px'>");
        for (String line : md.split("\n")) {
            String l = esc(line).replaceAll("\\*\\*(.+?)\\*\\*", "<b>$1</b>").replaceAll("`(.+?)`", "<code>$1</code>");
            if (line.startsWith("### ")) b.append("<div style='font-size:14px;font-weight:bold'>").append(l.substring(4)).append("</div><br>");
            else if (line.startsWith("- ")) b.append("&nbsp;&nbsp;• ").append(l.substring(2)).append("<br>");
            else b.append(l).append("<br>");
        }
        return b.append("</body></html>").toString();
    }

    private static String esc(String s) { return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"); }

    // ---------- Acciones ----------

    private List<Result> targetItems() {
        int[] sel = itemsTable.getSelectedRows();
        List<Result> l = new ArrayList<>();
        if (sel.length > 0) for (int i : sel) l.add(items.get(i));
        else if (selected != null && selected.level().equals("group")) l.add(selected.groups().get(0).representative());
        return l;
    }

    private void openWindow() {
        if (items.getRowCount() == 0) return;
        int i = Math.max(0, itemsTable.getSelectedRow());
        MessageWindow.open(api, store, actions, items.all(), i);
    }

    private void sendB2C() {
        List<Result> l = targetItems();
        if (l.isEmpty()) { info("Selecciona un grupo de respuesta o filas de la tabla inferior."); return; }
        actions.sendToBurp2Confluence(l);
    }

    private String scopeMarkdown() {
        if (selected == null) return null;
        if (selected.level().equals("group")) return Analysis.markdown(selected.groups().get(0), store::display);
        if (selected.level().equals("module")) {
            StringBuilder b = new StringBuilder(Analysis.moduleSummary(selected.groups(), store::display)).append('\n');
            for (Analysis.Group g : selected.groups()) b.append(Analysis.markdown(g, store::display)).append('\n');
            return b.toString();
        }
        return Analysis.report(selected.text().replaceAll("\\s+\\[.*$", ""), selected.groups(), store::display);
    }

    private void copyDetail() {
        String md = scopeMarkdown();
        if (md == null) { info("Selecciona un nodo del árbol."); return; }
        if (store.redact) md = com.blackcore.appsecsweep.util.Redactor.redactText(md);
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(md), null);
        info("Detalle copiado en Markdown (pégalo en Confluence o en el informe).");
    }

    private void exportReport() {
        if (selected == null) { info("Selecciona la tarjeta, corrida o endpoint a exportar."); return; }
        String md = scopeMarkdown();
        if (store.redact) md = com.blackcore.appsecsweep.util.Redactor.redactText(md);
        final String out = md;
        Exporter.save(this, api, "analisis-appsec-sweep.md", f -> Files.writeString(f.toPath(), out, StandardCharsets.UTF_8));
    }

    private void popup(MouseEvent e) {
        if (!e.isPopupTrigger()) return;
        int row = itemsTable.rowAtPoint(e.getPoint());
        if (row >= 0 && !itemsTable.isRowSelected(row)) itemsTable.setRowSelectionInterval(row, row);
        actions.menu(this::targetItems, null, this::openWindow).show(itemsTable, e.getX(), e.getY());
    }

    private void info(String m) { JOptionPane.showMessageDialog(this, m, "AppSec Sweep", JOptionPane.INFORMATION_MESSAGE); }

    private JButton btn(String t, Runnable r) {
        JButton b = new JButton(t);
        b.addActionListener(e -> r.run());
        return b;
    }

    // ---------- Tabla de pruebas del nodo ----------

    static final class ItemsModel extends AbstractTableModel {
        private final String[] cols = {"#", "Tipo", "Parámetro", "Payload", "Status", "Resultado", "Motivo"};
        private List<Result> rows = new ArrayList<>();
        void set(List<Result> r) { rows = r; fireTableDataChanged(); }
        Result get(int i) { return rows.get(i); }
        List<Result> all() { return rows; }
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Object getValueAt(int r, int c) {
            Result x = rows.get(r);
            return switch (c) {
                case 0 -> x.id;
                case 1 -> Profile.shortName(x.test.module);
                case 2 -> x.test.param;
                case 3 -> ResultStore.printable(x.test.payload);
                case 4 -> x.status;
                case 5 -> x.verdict.label;
                default -> x.reason;
            };
        }
    }

    /** Punto de color para el árbol. */
    record Dot(Color c) implements Icon {
        @Override public void paintIcon(Component comp, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(c);
            g2.fillOval(x + 2, y + 3, 10, 10);
            g2.dispose();
        }
        @Override public int getIconWidth() { return 14; }
        @Override public int getIconHeight() { return 16; }
    }
}
