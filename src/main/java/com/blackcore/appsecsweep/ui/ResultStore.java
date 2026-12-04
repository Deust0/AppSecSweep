package com.blackcore.appsecsweep.ui;

import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result;

import javax.swing.table.AbstractTableModel;
import java.util.*;
import java.util.function.Predicate;

/**
 * Modelo compartido por la tabla, el resumen y el árbol de tarjetas. Solo se modifica desde el hilo de Swing.
 * Mantiene las tarjetas de seguridad / HU, los alias de endpoints y la tarjeta activa (filtro global).
 */
final class ResultStore extends AbstractTableModel {

    static final String UNASSIGNED = "Sin asignar";
    static final String[] COLS = {"#", "Corrida", "Tarjeta / HU", "Endpoint", "Tipo de prueba", "Ubicación", "Parámetro", "Payload", "Status",
            "Longitud", "ms", "Esperado", "Contrato", "Resultado", "Motivo", "Validación (diccionario)", "Modo", "Ambiente"};
    static final int COL_RESULT = 13;

    private final List<Result> rows = new ArrayList<>();
    private final List<Runnable> listeners = new ArrayList<>();
    private final LinkedHashSet<String> groups = new LinkedHashSet<>();
    private final Map<String, String> aliases = new LinkedHashMap<>();
    /** Perfiles de cifrado definidos en la pestaña Cifrado (se guardan en el historial local). */
    private final List<Map<String, Object>> cryptoProfiles = new ArrayList<>();
    private History history;
    private String activeGroup; // null = todas
    /** Enmascarar secretos al copiar/exportar (activado por defecto). */
    boolean redact = true;

    void attach(History h) { this.history = h; }

    void onChange(Runnable r) { listeners.add(r); }

    private void changed() { listeners.forEach(Runnable::run); }

    // ---------- Resultados ----------

    void add(Result r) {
        if (r.group == null || r.group.isBlank()) r.group = UNASSIGNED;
        if (groups.add(r.group)) saveMeta();
        rows.add(r);
        fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
        if (history != null) history.save(r);
        changed();
    }

    /** Carga desde el historial sin volver a guardar. */
    void load(List<Result> rs, List<String> gs, Map<String, String> al, List<Map<String, Object>> crypto) {
        groups.addAll(gs);
        aliases.putAll(al);
        cryptoProfiles.addAll(crypto);
        for (Result r : rs) { rows.add(r); groups.add(r.group); }
        fireTableDataChanged();
        changed();
    }

    void delete(Predicate<Result> which) {
        List<Result> del = rows.stream().filter(which).toList();
        if (del.isEmpty()) return;
        rows.removeAll(del);
        if (history != null) history.delete(del);
        fireTableDataChanged();
        changed();
    }

    void clearAll() {
        rows.clear();
        groups.clear();
        aliases.clear();
        activeGroup = null;
        if (history != null) { history.clearAll(); saveMeta(); }
        fireTableDataChanged();
        changed();
    }

    Result get(int i) { return rows.get(i); }

    /** Línea base de la misma corrida y endpoint (para ubicar el payload por diferencia). */
    Result baselineFor(Result r) {
        for (Result x : rows)
            if (x.run == r.run && Objects.equals(x.endpoint, r.endpoint) && x.test != null && Profile.M_BASELINE.equals(x.test.module)) return x;
        return null;
    }
    List<Result> all() { return Collections.unmodifiableList(rows); }

    /** Resultados de la tarjeta activa (o todos). */
    List<Result> visible() {
        if (activeGroup == null) return all();
        return rows.stream().filter(r -> activeGroup.equals(r.group)).toList();
    }

    EnumMap<Result.Verdict, Integer> counts() {
        EnumMap<Result.Verdict, Integer> m = new EnumMap<>(Result.Verdict.class);
        for (Result.Verdict v : Result.Verdict.values()) m.put(v, 0);
        for (Result r : visible()) m.merge(r.verdict, 1, Integer::sum);
        return m;
    }

    // ---------- Tarjetas y alias ----------

    List<String> groups() {
        LinkedHashSet<String> g = new LinkedHashSet<>(groups);
        for (Result r : rows) g.add(r.group);
        return new ArrayList<>(g);
    }

    String activeGroup() { return activeGroup; }

    void setActiveGroup(String g) {
        activeGroup = g;
        fireTableDataChanged();
        changed();
    }

    void createGroup(String name) {
        if (groups.add(name.trim())) { saveMeta(); changed(); }
    }

    void renameGroup(String from, String to) {
        to = to.trim();
        List<Result> moved = new ArrayList<>();
        for (Result r : rows) if (from.equals(r.group)) { r.group = to; moved.add(r); }
        LinkedHashSet<String> ng = new LinkedHashSet<>();
        for (String g : groups) ng.add(g.equals(from) ? to : g);
        groups.clear();
        groups.addAll(ng);
        if (from.equals(activeGroup)) activeGroup = to;
        if (history != null) history.updateGroup(moved);
        saveMeta();
        fireTableDataChanged();
        changed();
    }

    /** Mueve resultados (endpoint dentro de una tarjeta) a otra tarjeta. */
    void move(Predicate<Result> which, String target) {
        target = target.trim();
        groups.add(target);
        List<Result> moved = new ArrayList<>();
        for (Result r : rows) if (which.test(r)) { r.group = target; moved.add(r); }
        if (history != null) history.updateGroup(moved);
        saveMeta();
        fireTableDataChanged();
        changed();
    }

    /** Elimina una tarjeta: sus resultados se borran o pasan a "Sin asignar". */
    void deleteGroup(String g, boolean deleteResults) {
        if (deleteResults) delete(r -> g.equals(r.group));
        else move(r -> g.equals(r.group), UNASSIGNED);
        groups.remove(g);
        if (g.equals(activeGroup)) activeGroup = null;
        saveMeta();
        fireTableDataChanged();
        changed();
    }

    String alias(String endpoint) { return aliases.get(endpoint); }

    String display(String endpoint) {
        String a = aliases.get(endpoint);
        return a == null || a.isBlank() ? endpoint : a;
    }

    void setAlias(String endpoint, String alias) {
        if (alias == null || alias.isBlank()) aliases.remove(endpoint); else aliases.put(endpoint, alias.trim());
        saveMeta();
        fireTableDataChanged();
        changed();
    }

    private void saveMeta() {
        if (history != null) history.saveMeta(new ArrayList<>(groups), aliases, cryptoProfiles);
    }

    List<Map<String, Object>> cryptoProfiles() { return cryptoProfiles; }

    void setCryptoProfiles(List<Map<String, Object>> l) {
        cryptoProfiles.clear();
        cryptoProfiles.addAll(l);
        saveMeta();
        changed();
    }

    // ---------- Tabla ----------

    @Override public int getRowCount() { return rows.size(); }
    @Override public int getColumnCount() { return COLS.length; }
    @Override public String getColumnName(int c) { return COLS[c]; }

    @Override public Class<?> getColumnClass(int c) {
        return switch (c) {
            case 0, 1, 8, 9 -> Integer.class;
            case 10 -> Long.class;
            default -> String.class;
        };
    }

    @Override public Object getValueAt(int row, int c) {
        Result r = rows.get(row);
        return switch (c) {
            case 0 -> r.id;
            case 1 -> r.run;
            case 2 -> r.group;
            case 3 -> display(r.endpoint);
            case 4 -> Profile.shortName(r.test.module);
            case 5 -> r.test.location;
            case 6 -> r.test.param;
            case 7 -> printable(r.test.payload);
            case 8 -> r.status;
            case 9 -> r.length;
            case 10 -> r.timeMs;
            case 11 -> r.expectedLabel();
            case 12 -> r.contractLabel();
            case 13 -> r.verdict.label;
            case 14 -> r.reason;
            case 15 -> r.validation;
            case 16 -> r.mode;
            case 17 -> r.environment;
            default -> "";
        };
    }

    static String printable(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder();
        for (char ch : s.toCharArray()) b.append(ch < 0x20 ? String.format("\\x%02x", (int) ch) : String.valueOf(ch));
        return b.length() > 140 ? b.substring(0, 140) + "…" : b.toString();
    }
}
