package com.blackcore.appsecsweep.ui;

import com.blackcore.appsecsweep.core.Result;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.tree.*;
import java.awt.*;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.List;
import java.util.function.Consumer;

/**
 * Pestaña "Tarjetas e historial": árbol Tarjeta/HU → endpoints, con conteos por resultado.
 * Permite crear, renombrar y eliminar tarjetas, mover endpoints entre tarjetas, poner alias y borrar el historial.
 */
final class HistoryPanel extends JPanel {

    private final ResultStore store;
    private DefaultMutableTreeNode root = new DefaultMutableTreeNode("Tarjetas / HU");
    private final DefaultTreeModel model = new DefaultTreeModel(root);
    private final JTree tree = new JTree(model);
    private final javax.swing.Timer refresh;

    /** Nodo de tarjeta o de endpoint. */
    record Node(String group, String endpoint, EnumMap<Result.Verdict, Integer> counts, long lastTs, ResultStore store) {
        @Override public String toString() {
            String c = "  [✖" + counts.getOrDefault(Result.Verdict.FALLA, 0) + "  ⚠" + counts.getOrDefault(Result.Verdict.REVISAR, 0)
                    + "  ✔" + counts.getOrDefault(Result.Verdict.CONTROL_OK, 0) + "]";
            if (endpoint == null)
                return group + c + (lastTs > 0 ? "   · última prueba " + new SimpleDateFormat("dd/MM/yyyy HH:mm").format(new Date(lastTs)) : "");
            return store.display(endpoint) + c;
        }
    }

    HistoryPanel(ResultStore store, String folder, Consumer<String> openGroupInSummary) {
        super(new BorderLayout());
        this.store = store;

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        bar.add(btn("Nueva tarjeta / HU", () -> {
            String n = JOptionPane.showInputDialog(this, "Nombre de la tarjeta de seguridad o HU (ej. HU-1234 Transferencias):");
            if (n != null && !n.isBlank()) store.createGroup(n);
        }));
        bar.add(btn("Renombrar", () -> {
            String g = selectedGroup();
            if (g == null) { info("Selecciona una tarjeta."); return; }
            String n = (String) JOptionPane.showInputDialog(this, "Nuevo nombre:", "Renombrar tarjeta", JOptionPane.PLAIN_MESSAGE, null, null, g);
            if (n != null && !n.isBlank() && !n.equals(g)) store.renameGroup(g, n);
        }));
        bar.add(btn("Mover a tarjeta…", this::moveSelected));
        bar.add(btn("Alias del endpoint…", () -> {
            List<Node> eps = selectedEndpoints();
            if (eps.isEmpty()) { info("Selecciona un endpoint."); return; }
            GroupDialogs.editAlias(this, store, eps.get(0).endpoint());
        }));
        bar.add(btn("Ver en Resumen", () -> {
            String g = selectedGroup();
            if (g == null && !selectedEndpoints().isEmpty()) g = selectedEndpoints().get(0).group();
            if (g != null) openGroupInSummary.accept(g);
        }));
        bar.add(new JSeparator(SwingConstants.VERTICAL));
        JButton delSel = btn("Eliminar seleccionados", this::deleteSelected);
        delSel.setForeground(Palette.RED);
        bar.add(delSel);
        JButton delRun = btn("Eliminar corrida…", this::deleteRun);
        delRun.setForeground(Palette.RED);
        delRun.setToolTipText("Elige una corrida (escaneo) de la tarjeta seleccionada y bórrala");
        bar.add(delRun);
        JButton delAll = btn("Borrar TODO el historial", () -> {
            if (JOptionPane.showConfirmDialog(this, "<html>Se eliminarán <b>todos</b> los resultados, tarjetas y alias del historial local.<br>"
                    + "Esta acción no se puede deshacer.</html>", "Borrar historial", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE)
                    == JOptionPane.OK_OPTION) store.clearAll();
        });
        delAll.setForeground(Palette.RED);
        bar.add(delAll);
        add(bar, BorderLayout.NORTH);

        tree.setRootVisible(true);
        tree.setRowHeight(24);
        tree.getSelectionModel().setSelectionMode(TreeSelectionModel.DISCONTIGUOUS_TREE_SELECTION);
        tree.setCellRenderer(new DefaultTreeCellRenderer() {
            @Override public Component getTreeCellRendererComponent(JTree t, Object value, boolean sel, boolean exp, boolean leaf, int row, boolean focus) {
                JLabel l = (JLabel) super.getTreeCellRendererComponent(t, value, sel, exp, leaf, row, focus);
                Object u = ((DefaultMutableTreeNode) value).getUserObject();
                if (u instanceof Node n) {
                    l.setFont(l.getFont().deriveFont(n.endpoint() == null ? Font.BOLD : Font.PLAIN));
                    if (!sel) l.setForeground(n.counts().getOrDefault(Result.Verdict.FALLA, 0) > 0 ? Palette.RED
                            : n.counts().getOrDefault(Result.Verdict.REVISAR, 0) > 0 ? new Color(0xB07D00) : Palette.INK);
                    l.setIcon(null);
                }
                return l;
            }
        });
        JScrollPane sp = new JScrollPane(tree);
        sp.setBorder(new EmptyBorder(0, 8, 8, 8));
        add(sp, BorderLayout.CENTER);

        JLabel note = new JLabel("  Historial local cifrado (AES-256-GCM) en " + folder + ": se conserva al cerrar Burp o cambiar de proyecto. "
                + "Nada sale de este equipo. \"Borrar TODO\" sobrescribe y elimina los archivos.");
        note.setForeground(Palette.MUTED);
        note.setBorder(new EmptyBorder(0, 6, 8, 6));
        add(note, BorderLayout.SOUTH);

        addHierarchyListener(e -> {
            if ((e.getChangeFlags() & java.awt.event.HierarchyEvent.SHOWING_CHANGED) != 0 && isShowing() && dirty) rebuild();
        });
        refresh = new javax.swing.Timer(600, e -> rebuild());
        refresh.setRepeats(false);
        store.onChange(refresh::restart);
        rebuild();
    }

    private JButton btn(String t, Runnable r) {
        JButton b = new JButton(t);
        b.addActionListener(e -> r.run());
        return b;
    }

    private void info(String m) { JOptionPane.showMessageDialog(this, m, "AppSec Sweep", JOptionPane.INFORMATION_MESSAGE); }

    private boolean dirty;

    private void rebuild() {
        if (!isShowing()) { dirty = true; return; }
        dirty = false;
        Set<String> expanded = new HashSet<>();
        for (int i = 0; i < tree.getRowCount(); i++) {
            TreePath p = tree.getPathForRow(i);
            if (tree.isExpanded(p) && ((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject() instanceof Node n && n.endpoint() == null)
                expanded.add(n.group());
        }
        // Raíz nueva: el árbol recalcula todas sus filas (evita filas encimadas tras recargar el historial)
        root = new DefaultMutableTreeNode(root.getUserObject());
        Map<String, Map<String, EnumMap<Result.Verdict, Integer>>> byGroup = new LinkedHashMap<>();
        Map<String, Long> lastTs = new HashMap<>();
        for (String g : store.groups()) byGroup.put(g, new LinkedHashMap<>());
        for (Result r : store.all()) {
            if (r.test == null) continue;
            byGroup.computeIfAbsent(r.group, k -> new LinkedHashMap<>())
                    .computeIfAbsent(r.endpoint, k -> new EnumMap<>(Result.Verdict.class)).merge(r.verdict, 1, Integer::sum);
            lastTs.merge(r.group, r.timestamp, Math::max);
        }
        for (Map.Entry<String, Map<String, EnumMap<Result.Verdict, Integer>>> g : byGroup.entrySet()) {
            EnumMap<Result.Verdict, Integer> total = new EnumMap<>(Result.Verdict.class);
            g.getValue().values().forEach(c -> c.forEach((k, v) -> total.merge(k, v, Integer::sum)));
            DefaultMutableTreeNode gn = new DefaultMutableTreeNode(new Node(g.getKey(), null, total, lastTs.getOrDefault(g.getKey(), 0L), store));
            for (Map.Entry<String, EnumMap<Result.Verdict, Integer>> e : g.getValue().entrySet())
                gn.add(new DefaultMutableTreeNode(new Node(g.getKey(), e.getKey(), e.getValue(), 0, store)));
            root.add(gn);
        }
        model.setRoot(root);
        tree.expandRow(0);
        for (int i = 0; i < tree.getRowCount(); i++) {
            TreePath p = tree.getPathForRow(i);
            if (((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject() instanceof Node n && n.endpoint() == null
                    && (expanded.contains(n.group()) || expanded.isEmpty())) tree.expandPath(p);
        }
    }

    private List<Node> selectedNodes() {
        List<Node> l = new ArrayList<>();
        TreePath[] ps = tree.getSelectionPaths();
        if (ps == null) return l;
        for (TreePath p : ps) if (((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject() instanceof Node n) l.add(n);
        return l;
    }

    private List<Node> selectedEndpoints() { return selectedNodes().stream().filter(n -> n.endpoint() != null).toList(); }

    private String selectedGroup() {
        return selectedNodes().stream().filter(n -> n.endpoint() == null).map(Node::group).findFirst().orElse(null);
    }

    private void moveSelected() {
        List<Node> sel = selectedNodes();
        if (sel.isEmpty()) { info("Selecciona endpoints o tarjetas."); return; }
        String target = GroupDialogs.chooseGroup(this, store, "Mover la selección (" + sel.size() + ") a la tarjeta / HU:");
        if (target == null) return;
        Set<String> groups = new HashSet<>();
        Set<String> eps = new HashSet<>();
        for (Node n : sel) if (n.endpoint() == null) groups.add(n.group()); else eps.add(n.group() + "\u0000" + n.endpoint());
        store.move(r -> groups.contains(r.group) || eps.contains(r.group + "\u0000" + r.endpoint), target);
    }

    /** Elimina una corrida (escaneo) de la tarjeta seleccionada. */
    private void deleteRun() {
        String g = selectedGroup();
        if (g == null && !selectedEndpoints().isEmpty()) g = selectedEndpoints().get(0).group();
        if (g == null) { info("Selecciona una tarjeta (o un endpoint de ella)."); return; }
        String card = g;
        Map<Integer, long[]> runs = new TreeMap<>(Comparator.reverseOrder());
        for (Result r : store.all()) if (card.equals(r.group)) {
            long[] v = runs.computeIfAbsent(r.run, k -> new long[]{0, Long.MAX_VALUE});
            v[0]++;
            if (r.timestamp > 0) v[1] = Math.min(v[1], r.timestamp);
        }
        if (runs.isEmpty()) { info("La tarjeta no tiene corridas."); return; }
        java.text.SimpleDateFormat f = new java.text.SimpleDateFormat("dd/MM/yyyy HH:mm");
        String[] opts = runs.entrySet().stream().map(e -> "Corrida #" + e.getKey() + (e.getValue()[1] == Long.MAX_VALUE ? "" : " · " + f.format(new Date(e.getValue()[1])))
                + " · " + e.getValue()[0] + " prueba(s)").toArray(String[]::new);
        JList<String> list = new JList<>(opts);
        list.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        list.setSelectedIndex(0);
        if (JOptionPane.showConfirmDialog(this, new Object[]{"Corridas de \"" + card + "\" a eliminar (no se puede deshacer):", new JScrollPane(list)},
                "Eliminar corrida", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
        List<Integer> keys = new ArrayList<>(runs.keySet());
        Set<Integer> del = new HashSet<>();
        for (int i : list.getSelectedIndices()) del.add(keys.get(i));
        if (!del.isEmpty()) store.delete(r -> card.equals(r.group) && del.contains(r.run));
    }

    private void deleteSelected() {
        List<Node> sel = selectedNodes();
        if (sel.isEmpty()) { info("Selecciona endpoints o tarjetas."); return; }
        Set<String> groups = new HashSet<>();
        Set<String> eps = new HashSet<>();
        for (Node n : sel) if (n.endpoint() == null) groups.add(n.group()); else eps.add(n.group() + "\u0000" + n.endpoint());
        if (JOptionPane.showConfirmDialog(this, "<html>Se eliminarán del proyecto los resultados de " + groups.size() + " tarjeta(s) y "
                + eps.size() + " endpoint(s) seleccionados.<br>No se puede deshacer.</html>", "Eliminar", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
        store.delete(r -> groups.contains(r.group) || eps.contains(r.group + "\u0000" + r.endpoint));
        for (String g : groups) store.deleteGroup(g, true);
    }
}
