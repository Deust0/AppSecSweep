package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Environment;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Transport;

import javax.swing.*;
import java.awt.*;
import java.nio.file.Path;

/**
 * Herramienta manual: ver en texto plano un request/response cifrado con JWE y
 * enviar a Repeater una versión editada y recifrada.
 */
public final class JweViewer {
    private JweViewer() {}

    public static void open(MontoyaApi api, Component parent, HttpRequestResponse rr) {
        String path = api.persistence().preferences().getString(ConfigDialog.K_PROFILE);
        if (path == null || path.isBlank()) {
            JOptionPane.showMessageDialog(parent, "Primero configura un perfil con ambientes JWE (en el diálogo de AppSec Sweep).",
                    "AppSec Sweep", JOptionPane.WARNING_MESSAGE);
            return;
        }
        Profile p = new Profile();
        try {
            p.loadFile(Path.of(path));
        } catch (Exception e) {
            JOptionPane.showMessageDialog(parent, "Error en el perfil: " + e.getMessage(), "AppSec Sweep", JOptionPane.ERROR_MESSAGE);
            return;
        }
        HttpRequest req = rr.request();
        Environment env = p.environmentFor(req.httpService().host(), req.path());
        if (env == null || !env.hasJwe()) {
            Environment[] withJwe = p.environments.stream().filter(Environment::hasJwe).toArray(Environment[]::new);
            if (withJwe.length == 0) {
                JOptionPane.showMessageDialog(parent, "El perfil no tiene ambientes con JWE.", "AppSec Sweep", JOptionPane.WARNING_MESSAGE);
                return;
            }
            env = (Environment) JOptionPane.showInputDialog(parent, "Ningún ambiente coincide con el host. Elige uno:", "AppSec Sweep",
                    JOptionPane.QUESTION_MESSAGE, null, withJwe, withJwe[0]);
            if (env == null) return;
        }
        Transport tr = new Transport(env);
        String reqPlain = tr.unwrapRequestBody(req.bodyToString());
        String respPlain = rr.response() == null ? null : tr.plainResponse(rr.response().bodyToString());

        JTextArea reqArea = area(reqPlain != null ? reqPlain : req.bodyToString());
        JTextArea respArea = area(respPlain != null ? respPlain : "(sin respuesta cifrada o no se pudo descifrar)");
        respArea.setEditable(false);
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                titled(reqArea, reqPlain != null ? "Request descifrado (editable)" : "Request (no se pudo descifrar; escribe el texto plano)"),
                titled(respArea, "Response descifrada"));
        split.setResizeWeight(0.5);
        split.setPreferredSize(new Dimension(1000, 520));

        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.add(new JLabel("Ambiente: " + env), BorderLayout.NORTH);
        panel.add(split, BorderLayout.CENTER);
        Object[] options = {"Cifrar y enviar a Repeater", "Cerrar"};
        int r = JOptionPane.showOptionDialog(parent, panel, "AppSec Sweep — JWE en texto plano", JOptionPane.DEFAULT_OPTION,
                JOptionPane.PLAIN_MESSAGE, null, options, options[1]);
        if (r == 0) {
            try {
                tr.unwrapRequestBody(req.bodyToString()); // conserva el envoltorio JSON si existe
                HttpRequest wire = tr.toWire(req.withBody(reqArea.getText()));
                api.repeater().sendToRepeater(wire, "ASW JWE");
            } catch (Exception e) {
                JOptionPane.showMessageDialog(parent, "No se pudo cifrar: " + e.getMessage(), "AppSec Sweep", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private static JTextArea area(String s) {
        JTextArea a = new JTextArea(s);
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setLineWrap(true);
        return a;
    }

    private static JComponent titled(JTextArea a, String t) {
        JScrollPane sp = new JScrollPane(a);
        sp.setBorder(BorderFactory.createTitledBorder(t));
        return sp;
    }
}
