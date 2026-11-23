package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.util.Redactor;

import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Menú contextual de resultados: enviar a herramientas de Burp y a otras extensiones, copiar evidencia. */
final class ToolActions {
    private final MontoyaApi api;
    private final Component owner;
    private final ResultStore store;

    ToolActions(MontoyaApi api, Component owner, ResultStore store) {
        this.api = api;
        this.owner = owner;
        this.store = store;
    }

    JPopupMenu menu(Supplier<List<Result>> selection, Consumer<String> filterEndpoint) {
        JPopupMenu m = new JPopupMenu();
        m.add(item("Enviar a Repeater", selection, rs -> rs.forEach(r ->
                api.repeater().sendToRepeater(r.rr.request(), "ASW #" + r.id + " " + Profile.shortName(r.test.module)))));
        m.add(item("Enviar a Intruder", selection, rs -> rs.forEach(r -> api.intruder().sendToIntruder(r.rr.request()))));
        JMenu cmp = new JMenu("Enviar a Comparer");
        cmp.add(item("Requests", selection, rs -> rs.forEach(r -> api.comparer().sendToComparer(r.rr.request().toByteArray()))));
        cmp.add(item("Responses", selection, rs -> rs.forEach(r -> {
            if (r.rr.response() != null) api.comparer().sendToComparer(r.rr.response().toByteArray());
        })));
        m.add(cmp);
        m.addSeparator();
        JMenuItem org = item("Enviar al Organizer (anotado) → otras extensiones / Burp2Confluence", selection, rs -> {
            rs.forEach(r -> api.organizer().sendToOrganizer(annotated(r)));
            info(rs.size() + " request(s) en el Organizer. Desde ahí, clic derecho → Extensions para usar Burp2Confluence u otra extensión.");
        });
        org.setToolTipText("Burp solo muestra los menús de otras extensiones en sus propias herramientas; el Organizer es el puente.");
        m.add(org);
        m.add(item("Enviar al Site map (anotado)", selection, rs -> {
            rs.forEach(r -> api.siteMap().add(annotated(r)));
            info(rs.size() + " request(s) agregados al Site map con anotación.");
        }));
        m.addSeparator();
        m.add(item("Copiar evidencia (request + response)", selection, this::copyEvidence));
        m.add(item("Copiar como curl", selection, rs -> copy(String.join("\n\n", rs.stream()
                .map(r -> store.redact ? Redactor.redactText(curlRedacted(r.rr.request())) : curl(r.rr.request())).toList()))));
        m.add(item("Copiar URL", selection, rs -> copy(String.join("\n", rs.stream().map(r -> r.rr.request().url()).toList()))));
        m.addSeparator();
        m.add(item("Mover a tarjeta / HU…", selection, rs -> {
            String target = GroupDialogs.chooseGroup(owner, store, "Mover " + rs.size() + " resultado(s) a:");
            if (target == null) return;
            Set<Integer> ids = new HashSet<>();
            rs.forEach(r -> ids.add(r.id));
            store.move(r -> ids.contains(r.id), target);
        }));
        m.add(item("Mover el endpoint completo a tarjeta / HU…", selection, rs -> {
            String target = GroupDialogs.chooseGroup(owner, store, "Mover el/los endpoint(s) seleccionados (todas sus pruebas en esa tarjeta) a:");
            if (target == null) return;
            Set<String> keys = new HashSet<>();
            rs.forEach(r -> keys.add(r.group + "\u0000" + r.endpoint));
            store.move(r -> keys.contains(r.group + "\u0000" + r.endpoint), target);
        }));
        m.add(item("Alias del endpoint…", selection, rs -> GroupDialogs.editAlias(owner, store, rs.get(0).endpoint)));
        if (filterEndpoint != null) {
            m.addSeparator();
            m.add(item("Filtrar por este endpoint", selection, rs -> filterEndpoint.accept(rs.get(0).endpoint)));
        }
        return m;
    }

    private JMenuItem item(String text, Supplier<List<Result>> sel, Consumer<List<Result>> action) {
        JMenuItem i = new JMenuItem(text);
        i.addActionListener(e -> {
            List<Result> rs = sel.get().stream().filter(r -> r.rr != null).toList();
            if (rs.isEmpty()) { info("Selecciona filas que tengan request."); return; }
            try { action.accept(rs); }
            catch (Exception ex) { api.logging().logToError("[AppSec Sweep] " + text + ": " + ex); info("Error: " + ex.getMessage()); }
        });
        return i;
    }

    static HttpRequestResponse annotated(Result r) {
        return r.rr.withAnnotations(Annotations.annotations(r.evidenceNote(), r.verdict.color));
    }

    void copyEvidence(List<Result> rs) {
        StringBuilder b = new StringBuilder();
        for (Result r : rs) {
            b.append("=== ").append(r.validation).append(" — ").append(r.verdict.label).append(" ===\n");
            boolean red = store.redact;
            b.append("Tarjeta / HU: ").append(r.group).append("\n");
            b.append(r.evidenceNote()).append("\n\n--- REQUEST ---\n").append(raw(r.rr, true, red));
            if (r.requestPlain != null) b.append("\n\n--- REQUEST (texto plano antes de cifrar) ---\n").append(red ? Redactor.redactText(r.requestPlain) : r.requestPlain);
            b.append("\n\n--- RESPONSE ---\n").append(raw(r.rr, false, red));
            if (r.responsePlain != null) b.append("\n\n--- RESPONSE (descifrada) ---\n").append(red ? Redactor.redactText(r.responsePlain) : r.responsePlain);
            b.append("\n\n");
        }
        copy(b.toString());
        info(rs.size() + " evidencia(s) copiadas al portapapeles" + (store.redact ? " (secretos enmascarados)." : " (SIN enmascarar)."));
    }

    static String raw(HttpRequestResponse rr, boolean request, boolean redact) {
        if (rr == null) return "";
        String s;
        if (request) s = new String(rr.request().toByteArray().getBytes(), StandardCharsets.UTF_8);
        else if (rr.response() == null) return "(sin respuesta)";
        else s = new String(rr.response().toByteArray().getBytes(), StandardCharsets.UTF_8);
        if (s.length() > 20000) s = s.substring(0, 20000) + "\n...[truncado]";
        return redact ? Redactor.redactMessage(s) : s;
    }

    /** curl con cabeceras sensibles enmascaradas. */
    static String curlRedacted(HttpRequest r) {
        StringBuilder b = new StringBuilder("curl -i -s -k -X ").append(r.method()).append(" '").append(r.url().replace("'", "'\\''")).append("'");
        for (HttpHeader h : r.headers()) {
            String n = h.name().toLowerCase();
            if (n.equals("host") || n.equals("content-length")) continue;
            String line = Redactor.redactMessage(h.name() + ": " + h.value());
            b.append(" \\\n  -H '").append(line.replace("'", "'\\''")).append("'");
        }
        String body = r.bodyToString();
        if (body != null && !body.isEmpty()) b.append(" \\\n  --data-binary '").append(body.replace("'", "'\\''")).append("'");
        return b.toString();
    }

    static String curl(HttpRequest r) {
        StringBuilder b = new StringBuilder("curl -i -s -k -X ").append(r.method()).append(" '").append(r.url().replace("'", "'\\''")).append("'");
        for (HttpHeader h : r.headers()) {
            String n = h.name().toLowerCase();
            if (n.equals("host") || n.equals("content-length")) continue;
            b.append(" \\\n  -H '").append((h.name() + ": " + h.value()).replace("'", "'\\''")).append("'");
        }
        String body = r.bodyToString();
        if (body != null && !body.isEmpty()) b.append(" \\\n  --data-binary '").append(body.replace("'", "'\\''")).append("'");
        return b.toString();
    }

    private void copy(String s) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(s), null);
    }

    private void info(String msg) {
        JOptionPane.showMessageDialog(owner, msg, "AppSec Sweep", JOptionPane.INFORMATION_MESSAGE);
    }
}
