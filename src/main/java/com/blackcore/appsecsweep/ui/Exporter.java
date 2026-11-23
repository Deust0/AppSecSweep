package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;

import javax.swing.*;
import java.awt.*;
import java.io.File;

/** Diálogo "Guardar como" común. */
final class Exporter {
    private Exporter() {}

    static void save(Component owner, MontoyaApi api, String name, ResultsPanel.IoAction action) {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File(name));
        if (fc.showSaveDialog(owner) != JFileChooser.APPROVE_OPTION) return;
        try {
            action.run(fc.getSelectedFile());
            JOptionPane.showMessageDialog(owner, "Exportado: " + fc.getSelectedFile().getAbsolutePath(), "AppSec Sweep", JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            api.logging().logToError("[AppSec Sweep] Error al exportar: " + ex);
            JOptionPane.showMessageDialog(owner, "Error al exportar: " + ex.getMessage(), "AppSec Sweep", JOptionPane.ERROR_MESSAGE);
        }
    }
}
