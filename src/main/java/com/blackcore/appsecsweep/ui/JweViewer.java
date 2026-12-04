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
 * Herramienta manual: ver en texto plano un request/response cifrado (JWE o híbrido x-key/x-iv) y
 * enviar a Repeater una versión editada y recifrada con una llave/IV nuevos.
 */
public final class JweViewer {
    private JweViewer() {}

    public static void open(MontoyaApi api, Component parent, HttpRequestResponse rr, java.util.List<java.util.Map<String, Object>> crypto) {
        Profile p = new Profile();
        String path = api.persistence().preferences().getString(ConfigDialog.K_PROFILE);
        if (path != null && !path.isBlank()) {
            try {
                p.loadFile(Path.of(path));
            } catch (Exception e) {
                JOptionPane.showMessageDialog(parent, "Error en el perfil: " + e.getMessage(), "AppSec Sweep", JOptionPane.ERROR_MESSAGE);
                return;
            }
        }
        for (java.util.Map<String, Object> cm : crypto) {
            try { p.environments.add(Environment.fromMap(cm)); } catch (Exception ignored) { }
        }
        HttpRequest req = rr.request();
        Environment env = p.environmentFor(req.httpService().host(), req.path());
        if (env == null || !env.hasCrypto()) {
            Environment[] withCrypto = p.environments.stream().filter(Environment::hasCrypto).toArray(Environment[]::new);
            if (withCrypto.length == 0) {
                JOptionPane.showMessageDialog(parent, "No hay perfiles de cifrado. Configúralos en la pestaña Cifrado de AppSec Sweep.",
                        "AppSec Sweep", JOptionPane.WARNING_MESSAGE);
                return;
            }
            env = (Environment) JOptionPane.showInputDialog(parent, "Ningún perfil coincide con el host. Elige uno:", "AppSec Sweep",
                    JOptionPane.QUESTION_MESSAGE, null, withCrypto, withCrypto[0]);
            if (env == null) return;
        }
        Transport tr = new Transport(env);
        String reqPlain = tr.unwrap(req);
        java.util.Map<String, String> rh = new java.util.HashMap<>();
        if (rr.response() != null) for (burp.api.montoya.http.message.HttpHeader h : rr.response().headers()) rh.put(h.name().toLowerCase(java.util.Locale.ROOT), h.value());
        String respPlain = rr.response() == null ? null : tr.plainResponse(rr.response().bodyToString(), rh, tr.capturedSession());

        JTextArea reqArea = area(reqPlain != null ? reqPlain : req.bodyToString());
        JTextArea respArea = area(respPlain != null ? respPlain : "(sin respuesta cifrada o no se pudo descifrar)");
        respArea.setEditable(false);
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                titled(reqArea, reqPlain != null ? "Request descifrado (editable)" : "Request (no se pudo descifrar; escribe el texto plano)"),
                titled(respArea, "Response descifrada"));
        split.setResizeWeight(0.5);
        split.setPreferredSize(new Dimension(1000, 520));

        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.add(new JLabel("Perfil: " + env.name + " · " + env.schemeLabel()), BorderLayout.NORTH);
        panel.add(split, BorderLayout.CENTER);
        Object[] options = {"Cifrar y enviar a Repeater", "Cerrar"};
        int r = JOptionPane.showOptionDialog(parent, panel, "AppSec Sweep — JWE en texto plano", JOptionPane.DEFAULT_OPTION,
                JOptionPane.PLAIN_MESSAGE, null, options, options[1]);
        if (r == 0) {
            try {
                HttpRequest logical = tr.logicalFrom(req, reqArea.getText());
                HttpRequest wire = tr.toWire(logical);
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
