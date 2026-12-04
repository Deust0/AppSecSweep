package com.blackcore.appsecsweep.ui;

import javax.swing.*;
import java.awt.*;

/** Diálogos para elegir/crear tarjetas y editar alias de endpoints. */
final class GroupDialogs {
    private GroupDialogs() {}

    /** Combo editable con las tarjetas existentes; permite escribir una nueva. Devuelve null si se cancela. */
    static String chooseGroup(Component owner, ResultStore store, String message) {
        JComboBox<String> combo = new JComboBox<>(store.groups().toArray(new String[0]));
        combo.setEditable(true);
        if (store.activeGroup() != null) combo.setSelectedItem(store.activeGroup());
        JPanel p = new JPanel(new BorderLayout(0, 6));
        p.add(new JLabel("<html>" + message + "<br><small>Elige una tarjeta existente o escribe el nombre de una nueva "
                + "(ej. HU-1234 Transferencias / TS-88 Tarjeta de seguridad)</small></html>"), BorderLayout.NORTH);
        p.add(combo, BorderLayout.CENTER);
        if (JOptionPane.showConfirmDialog(owner, p, "AppSec Sweep — tarjeta / HU", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) return null;
        Object v = combo.getEditor().getItem();
        String s = v == null ? "" : v.toString().trim();
        return s.isEmpty() ? null : s;
    }

    static void editAlias(Component owner, ResultStore store, String endpoint) {
        String current = store.alias(endpoint);
        Object v = JOptionPane.showInputDialog(owner, "<html>Alias para mostrar en el resumen e informes:<br><small>" + endpoint
                        + "</small><br><small>Déjalo vacío para quitar el alias.</small></html>", "AppSec Sweep — alias del endpoint",
                JOptionPane.PLAIN_MESSAGE, null, null, current == null ? "" : current);
        if (v != null) store.setAlias(endpoint, v.toString());
    }
}
