package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.persistence.Preferences;
import com.blackcore.appsecsweep.core.Environment;
import com.blackcore.appsecsweep.core.Profile;

import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/** Diálogo previo a cada corrida. Recuerda la última configuración en las preferencias de Burp. */
public final class ConfigDialog {
    private ConfigDialog() {}

    static final String K_MODE = "appsecsweep.mode";
    public static final String K_PROFILE = "appsecsweep.profile";
    static final String K_MODULES = "appsecsweep.modules2";
    static final String K_KEYS = "appsecsweep.sessionKeys";
    static final String K_THREADS = "appsecsweep.threads";
    static final String K_DELAY = "appsecsweep.delay";
    /** La sesión B (tokens) NO se guarda en preferencias: vive solo en memoria mientras Burp está abierto. */
    private static String sessionBMemory = "";
    static final String K_RL = "appsecsweep.rl";
    static final String K_SCOPE = "appsecsweep.scope";
    static final String K_ENV = "appsecsweep.env";

    private static final String ENV_AUTO = "Automático por host";

    /** Solo para generar las vistas del manual sin pantalla (null en uso normal). */
    static java.util.function.ToIntFunction<JComponent> previewHook;

    public static Profile show(MontoyaApi api, Component parent, int requestCount, java.util.List<String> groups, String activeGroup) {
        return show(api, parent, requestCount, groups, activeGroup, java.util.List.of());
    }

    /** @param crypto perfiles de la pestaña Cifrado (se suman a los ambientes del perfil JSON) */
    public static Profile show(MontoyaApi api, Component parent, int requestCount, java.util.List<String> groups, String activeGroup,
                               java.util.List<Map<String, Object>> crypto) {
        Preferences prefs = api.persistence().preferences();
        prefs.deleteString("appsecsweep.sessionB"); // limpieza de versiones anteriores que la guardaban
        Profile defaults = new Profile();

        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints g = new GridBagConstraints();
        g.gridx = 0; g.gridy = 0; g.anchor = GridBagConstraints.WEST; g.insets = new Insets(4, 4, 4, 4);
        g.fill = GridBagConstraints.HORIZONTAL; g.weightx = 1;

        panel.add(new JLabel("<html><b>" + requestCount + " request(s) seleccionado(s).</b> "
                + "Usar solo en ambientes autorizados (QA / desarrollo / testing).</html>"), g);

        // Tarjeta / HU
        g.gridy++;
        JPanel card = section("Tarjeta de seguridad / HU (agrupa los resultados en el historial)");
        card.setLayout(new BorderLayout());
        JComboBox<String> group = new JComboBox<>(groups.toArray(new String[0]));
        group.setEditable(true);
        group.setSelectedItem(activeGroup != null ? activeGroup : groups.isEmpty() ? "Sin asignar" : groups.get(groups.size() - 1));
        card.add(group, BorderLayout.CENTER);
        panel.add(card, g);

        // Perfil
        g.gridy++;
        JPanel prof = section("Perfil JSON (contrato, ambientes/gatekeepers, diccionario) — opcional");
        prof.setLayout(new BorderLayout(6, 6));
        JTextField profilePath = new JTextField(nz(prefs.getString(K_PROFILE)), 40);
        JButton browse = new JButton("Buscar…");
        prof.add(profilePath, BorderLayout.CENTER);
        prof.add(browse, BorderLayout.EAST);
        JLabel profStatus = new JLabel(" ");
        profStatus.setForeground(Palette.MUTED);
        prof.add(profStatus, BorderLayout.SOUTH);
        panel.add(prof, g);

        // Objetivo
        g.gridy++;
        JPanel target = section("Objetivo");
        target.setLayout(new GridLayout(0, 2, 8, 6));
        JComboBox<Profile.Mode> mode = new JComboBox<>(Profile.Mode.values());
        String savedMode = prefs.getString(K_MODE);
        mode.setSelectedItem(savedMode == null ? Profile.Mode.AUTO : safeMode(savedMode));
        JComboBox<Object> env = new JComboBox<>();
        target.add(new JLabel("Tipo de objetivo:"));
        target.add(mode);
        target.add(new JLabel("Ambiente / gatekeeper JWE:"));
        target.add(env);
        String[] keyOpts = {"Según el perfil de cifrado", "Aleatorios por request (variables)", "Los del request capturado (línea base)"};
        JComboBox<String> keys = new JComboBox<>(keyOpts);
        String savedKeys = prefs.getString(K_KEYS);
        if (savedKeys != null) try { keys.setSelectedIndex(Integer.parseInt(savedKeys)); } catch (Exception ignored) { }
        keys.setToolTipText("<html>Híbrido: con qué x-key/x-iv se cifra el body (\"data\") de cada prueba.<br>"
                + "Capturado = se reenvían los x-key/x-iv del request y data se cifra con su llave AES<br>"
                + "(se obtiene con la privada del gatekeeper de QA o se pide al iniciar la corrida).</html>");
        target.add(new JLabel("x-key / x-iv:"));
        target.add(keys);
        JCheckBox scope = new JCheckBox("Solo requests dentro del scope de Burp", !"false".equals(prefs.getString(K_SCOPE)));
        target.add(scope);
        panel.add(target, g);

        // Módulos
        g.gridy++;
        JPanel mods = section("Tipos de prueba");
        mods.setLayout(new GridLayout(0, 2, 8, 2));
        String saved = prefs.getString(K_MODULES);
        Map<String, JCheckBox> boxes = new LinkedHashMap<>();
        for (Map.Entry<String, String[]> e : Profile.MODULES.entrySet()) {
            boolean on = saved != null ? saved.contains(e.getKey() + ";") : defaults.modules.contains(e.getKey());
            JCheckBox cb = new JCheckBox(e.getValue()[0], on);
            cb.setToolTipText(e.getValue()[1]);
            boxes.put(e.getKey(), cb);
            mods.add(cb);
        }
        JPanel modsWrap = new JPanel(new BorderLayout());
        modsWrap.setBorder(mods.getBorder());
        mods.setBorder(null);
        modsWrap.add(mods, BorderLayout.CENTER);
        JPanel quick = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        JButton all = new JButton("Todas");
        all.addActionListener(e -> boxes.values().forEach(b -> b.setSelected(true)));
        JButton none = new JButton("Ninguna");
        none.addActionListener(e -> boxes.values().forEach(b -> b.setSelected(false)));
        quick.add(all);
        quick.add(none);
        quick.add(new JLabel("  (pasa el mouse sobre cada tipo para ver qué hace)"));
        modsWrap.add(quick, BorderLayout.SOUTH);
        panel.add(modsWrap, g);

        // Velocidad
        g.gridy++;
        JPanel perf = section("Velocidad");
        perf.setLayout(new FlowLayout(FlowLayout.LEFT));
        JSpinner threads = new JSpinner(new SpinnerNumberModel(parseInt(prefs.getString(K_THREADS), defaults.threads), 1, 20, 1));
        JSpinner delay = new JSpinner(new SpinnerNumberModel(parseInt(prefs.getString(K_DELAY), defaults.delayMs), 0, 10000, 50));
        perf.add(new JLabel("Hilos:")); perf.add(threads);
        perf.add(new JLabel("   Retardo por request (ms):")); perf.add(delay);
        panel.add(perf, g);

        // Pruebas controladas
        g.gridy++;
        JPanel ctl = section("Pruebas controladas (solo si están marcadas: Smuggling / Rate limit)");
        ctl.setLayout(new GridLayout(0, 4, 8, 4));
        String[] rl = nz(prefs.getString(K_RL)).split(";");
        JSpinner rlN = new JSpinner(new SpinnerNumberModel(parseInt(rl.length > 0 ? rl[0] : null, defaults.rlRequests), 5, 200, 5));
        JSpinner rlC = new JSpinner(new SpinnerNumberModel(parseInt(rl.length > 1 ? rl[1] : null, defaults.rlConcurrency), 1, 5, 1));
        JCheckBox rlNonIdem = new JCheckBox("Permitir POST/PUT en rate limit", false);
        rlNonIdem.setToolTipText("Solo si el endpoint no crea ni modifica datos, o QA lo autoriza");
        JCheckBox rlBypass = new JCheckBox("Probar evasión por cabeceras de IP", !(rl.length > 2 && "false".equals(rl[2])));
        JSpinner smT = new JSpinner(new SpinnerNumberModel(parseInt(rl.length > 3 ? rl[3] : null, defaults.smugglingTimeoutMs), 3000, 20000, 500));
        ctl.add(new JLabel("Rate limit: solicitudes"));
        ctl.add(rlN);
        ctl.add(new JLabel("Concurrencia"));
        ctl.add(rlC);
        ctl.add(rlNonIdem);
        ctl.add(rlBypass);
        ctl.add(new JLabel("Smuggling: timeout (ms)"));
        ctl.add(smT);
        panel.add(ctl, g);

        // Sesión B
        g.gridy++;
        JTextArea sessionB = new JTextArea(sessionBMemory, 3, 50);
        JScrollPane sp = new JScrollPane(sessionB);
        sp.setBorder(BorderFactory.createTitledBorder("Sesión B para Autorización (una cabecera por línea). No se guarda en disco: solo en memoria mientras Burp esté abierto"));
        panel.add(sp, g);

        // Cargar ambientes del perfil
        Runnable loadEnvs = () -> {
            env.removeAllItems();
            env.addItem(ENV_AUTO);
            env.addItem(Profile.NO_ENV);
            for (Map<String, Object> cm : crypto) {
                try { env.addItem(Environment.fromMap(cm)); } catch (Exception ex) { api.logging().logToError("[AppSec Sweep] Perfil de cifrado inválido: " + ex.getMessage()); }
            }
            String path = profilePath.getText().trim();
            if (path.isEmpty()) {
                profStatus.setText("Sin perfil JSON: se usan valores por defecto" + (crypto.isEmpty() ? "." : " y " + crypto.size() + " perfil(es) de la pestaña Cifrado."));
                String savedEnv0 = prefs.getString(K_ENV);
                for (int i = 0; i < env.getItemCount(); i++) if (String.valueOf(env.getItemAt(i)).equals(savedEnv0)) env.setSelectedIndex(i);
                return;
            }
            try {
                Profile tmp = new Profile();
                tmp.loadFile(Path.of(path));
                for (Environment e : tmp.environments) env.addItem(e);
                profStatus.setText("Perfil OK: " + tmp.environments.size() + " ambiente(s), " + tmp.fieldRegex.size()
                        + " regex de campos, " + tmp.headerRegex.size() + " de cabeceras.");
                profStatus.setForeground(Palette.GREEN);
            } catch (Exception ex) {
                profStatus.setText("Error en el perfil: " + ex.getMessage());
                profStatus.setForeground(Palette.RED);
            }
            String savedEnv = prefs.getString(K_ENV);
            for (int i = 0; i < env.getItemCount(); i++) if (String.valueOf(env.getItemAt(i)).equals(savedEnv)) env.setSelectedIndex(i);
        };
        browse.addActionListener(e -> {
            JFileChooser fc = new JFileChooser();
            if (!profilePath.getText().isBlank()) fc.setSelectedFile(new File(profilePath.getText()));
            if (fc.showOpenDialog(panel) == JFileChooser.APPROVE_OPTION) {
                profilePath.setText(fc.getSelectedFile().getAbsolutePath());
                loadEnvs.run();
            }
        });
        profilePath.addActionListener(e -> loadEnvs.run());
        loadEnvs.run();

        JScrollPane scroll = new JScrollPane(panel);
        scroll.setPreferredSize(new Dimension(820, Math.min(760, panel.getPreferredSize().height + 30)));
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        int opt = previewHook != null ? previewHook.applyAsInt(panel) : JOptionPane.showConfirmDialog(parent, scroll, "AppSec Sweep — configurar corrida",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (opt != JOptionPane.OK_OPTION) return null;

        Profile p = new Profile();
        if (!profilePath.getText().isBlank()) {
            try {
                p.loadFile(Path.of(profilePath.getText().trim()));
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(parent, "No se pudo cargar el perfil: " + ex.getMessage(), "AppSec Sweep", JOptionPane.ERROR_MESSAGE);
                return null;
            }
        }
        for (Map<String, Object> cm : crypto) {
            try { p.environments.add(Environment.fromMap(cm)); } catch (Exception ignored) { }
        }
        p.mode = (Profile.Mode) mode.getSelectedItem();
        Object envSel = env.getSelectedItem();
        if (envSel == Profile.NO_ENV) p.forcedEnvironment = Profile.NO_ENV;
        else if (envSel instanceof Environment e) {
            for (Environment pe : p.environments) if (pe.name.equals(e.name)) p.forcedEnvironment = pe;
        }
        p.onlyInScope = scope.isSelected();
        p.sessionOverride = switch (keys.getSelectedIndex()) {
            case 1 -> com.blackcore.appsecsweep.crypto.Hybrid.SessionMode.RANDOM;
            case 2 -> com.blackcore.appsecsweep.crypto.Hybrid.SessionMode.CAPTURED;
            default -> null;
        };
        prefs.setString(K_KEYS, String.valueOf(keys.getSelectedIndex()));
        p.modules.clear();
        StringBuilder ms = new StringBuilder();
        boxes.forEach((k, cb) -> { if (cb.isSelected()) { p.modules.add(k); ms.append(k).append(';'); } });
        p.threads = (Integer) threads.getValue();
        p.delayMs = (Integer) delay.getValue();
        if (!sessionB.getText().isBlank()) p.parseSessionB(sessionB.getText());
        Object gsel = group.getEditor().getItem();
        p.group = gsel == null || gsel.toString().isBlank() ? "Sin asignar" : gsel.toString().trim();
        p.rlRequests = (Integer) rlN.getValue();
        p.rlConcurrency = (Integer) rlC.getValue();
        p.rlAllowNonIdempotent = rlNonIdem.isSelected();
        p.rlTestBypass = rlBypass.isSelected();
        p.smugglingTimeoutMs = (Integer) smT.getValue();
        sessionBMemory = sessionB.getText();

        prefs.setString(K_MODE, p.mode.name());
        prefs.setString(K_PROFILE, profilePath.getText().trim());
        prefs.setString(K_MODULES, ms.toString());
        prefs.setString(K_THREADS, String.valueOf(p.threads));
        prefs.setString(K_DELAY, String.valueOf(p.delayMs));
        prefs.setString(K_RL, p.rlRequests + ";" + p.rlConcurrency + ";" + p.rlTestBypass + ";" + p.smugglingTimeoutMs);
        prefs.setString(K_SCOPE, String.valueOf(p.onlyInScope));
        prefs.setString(K_ENV, String.valueOf(envSel));

        if (p.modules.contains(Profile.M_AUTHZ) && p.sessionB.isEmpty())
            api.logging().logToOutput("[AppSec Sweep] Autorización activa pero sin sesión B: se omite.");
        return p;
    }

    private static JPanel section(String title) {
        JPanel p = new JPanel();
        p.setBorder(BorderFactory.createTitledBorder(title));
        return p;
    }

    private static Profile.Mode safeMode(String s) {
        try { return Profile.Mode.valueOf(s); } catch (Exception e) { return Profile.Mode.AUTO; }
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private static int parseInt(String s, int def) {
        try { return s == null ? def : Integer.parseInt(s); } catch (NumberFormatException e) { return def; }
    }
}
