package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.*;
import com.blackcore.appsecsweep.core.Environment;
import com.blackcore.appsecsweep.core.LiveCrypto;
import com.blackcore.appsecsweep.core.Profile;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Descifrado automático en los editores de Burp (Proxy, Repeater, historial, Logger…):
 * pestaña "AppSec Sweep 🔓" en el request y en la response, con el texto plano y el log del proceso criptográfico.
 * En Repeater el texto plano del request es editable: al volver a la pestaña Raw, el request sale recifrado
 * (llave AES e IV nuevos) y su respuesta se descifra con esa misma sesión.
 */
public final class CryptoEditors {
    private CryptoEditors() {}

    public static final String CAPTION = "AppSec Sweep 🔓";

    /** Registra las pestañas de descifrado y el cifrado al vuelo (cabecera X-ASW-Cifrar). */
    public static LiveCrypto register(MontoyaApi api, Supplier<List<Map<String, Object>>> cryptoProfiles,
                                      java.util.function.UnaryOperator<HttpRequest> beforeEncrypt) {
        LiveCrypto live = new LiveCrypto(environments(api, cryptoProfiles));
        api.userInterface().registerHttpRequestEditorProvider(ctx -> new RequestTab(live, ctx.editorMode() == EditorMode.DEFAULT));
        api.userInterface().registerHttpResponseEditorProvider(ctx -> new ResponseTab(live));
        api.http().registerHttpHandler(new HttpHandler() {
            @Override public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
                boolean flow = r.hasHeader(FlowsPanel.RUN_HEADER);
                if (!flow && !r.hasHeader(LiveCrypto.ENCRYPT_HEADER)) return RequestToBeSentAction.continueWith(r);
                HttpRequest in = r;
                if (flow) {
                    try {
                        HttpRequest x = beforeEncrypt.apply(r);
                        if (x != null) in = x;
                    } catch (Exception e) {
                        api.logging().logToError("[AppSec Sweep] No se pudo ejecutar el flujo de " + FlowsPanel.RUN_HEADER + ": " + e.getMessage());
                        in = r.withRemovedHeader(FlowsPanel.RUN_HEADER);
                    }
                    if (!in.hasHeader(LiveCrypto.ENCRYPT_HEADER))
                        return RequestToBeSentAction.continueWith(in, r.annotations().withNotes("AppSec Sweep: variables del flujo aplicadas (" + FlowsPanel.RUN_HEADER + ")"));
                }
                try {
                    HttpRequest w = live.encryptIfMarked(in);
                    return RequestToBeSentAction.continueWith(w, r.annotations().withNotes(
                            "AppSec Sweep: cifrado al vuelo (" + LiveCrypto.ENCRYPT_HEADER + "); la respuesta se descifra en la pestaña " + CAPTION));
                } catch (Exception e) {
                    api.logging().logToError("[AppSec Sweep] No se pudo cifrar al vuelo: " + e.getMessage());
                    return RequestToBeSentAction.continueWith(in.withRemovedHeader(LiveCrypto.ENCRYPT_HEADER),
                            r.annotations().withNotes("AppSec Sweep: NO se pudo cifrar (" + e.getMessage() + ")"));
                }
            }

            @Override public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
                return ResponseReceivedAction.continueWith(r);
            }
        });
        return live;
    }

    /** Ambientes con cifrado: perfiles de la pestaña Cifrado + los del perfil JSON configurado (con caché). */
    static Supplier<List<Environment>> environments(MontoyaApi api, Supplier<List<Map<String, Object>>> cryptoProfiles) {
        Object[] cache = {null, null};
        return () -> {
            List<Map<String, Object>> maps = cryptoProfiles.get();
            String path = api.persistence().preferences().getString(ConfigDialog.K_PROFILE);
            long mtime = 0;
            try { if (path != null && !path.isBlank()) mtime = Files.getLastModifiedTime(Path.of(path)).toMillis(); } catch (Exception ignored) { }
            String key = maps.hashCode() + "|" + path + "|" + mtime;
            if (key.equals(cache[0])) {
                @SuppressWarnings("unchecked") List<Environment> l = (List<Environment>) cache[1];
                return l;
            }
            List<Environment> out = new ArrayList<>();
            for (Map<String, Object> m : maps) {
                try { out.add(Environment.fromMap(m)); } catch (Exception ignored) { }
            }
            if (path != null && !path.isBlank()) {
                try {
                    Profile p = new Profile();
                    p.loadFile(Path.of(path));
                    out.addAll(p.environments);
                } catch (Exception ignored) { }
            }
            cache[0] = key;
            cache[1] = out;
            return out;
        };
    }

    // ======================================================================

    /** Panel común: texto plano arriba, log del proceso criptográfico abajo. */
    private static final class View {
        final JTextArea plain = area();
        final JTextArea log = area();
        final JLabel status = new JLabel();
        final JPanel root = new JPanel(new BorderLayout());

        View(boolean editable) {
            plain.setEditable(editable);
            log.setEditable(false);
            log.setForeground(new Color(0x4B5563));
            status.setBorder(new EmptyBorder(4, 6, 4, 6));
            JSplitPane sp = new JSplitPane(JSplitPane.VERTICAL_SPLIT, titled(plain, editable
                    ? "Texto plano (editable: al volver a Raw se recifra con llave e IV nuevos)" : "Texto plano"), titled(log, "Proceso criptográfico"));
            sp.setResizeWeight(0.62);
            root.add(status, BorderLayout.NORTH);
            root.add(sp, BorderLayout.CENTER);
        }

        void show(LiveCrypto.Decrypted d, String fallback) {
            status.setText(d.env() == null ? "Sin perfil de cifrado" : (d.ok() ? "✔ " : "⚠ ") + d.env().name + " · " + d.env().schemeLabel());
            plain.setText(d.plain() != null ? pretty(d.plain()) : fallback);
            plain.setCaretPosition(0);
            log.setText(d.log() == null ? "" : d.log().trim());
            log.setCaretPosition(0);
        }

        private static JTextArea area() {
            JTextArea a = new JTextArea();
            a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            a.setLineWrap(true);
            return a;
        }

        private static JComponent titled(JComponent c, String t) {
            JScrollPane s = new JScrollPane(c);
            s.setBorder(BorderFactory.createTitledBorder(t));
            return s;
        }
    }

    /** JSON con sangría (para leer mejor), o el texto tal cual. */
    static String pretty(String s) {
        String t = s.trim();
        if (!com.blackcore.appsecsweep.util.Json.looksLikeJson(t)) return s;
        StringBuilder b = new StringBuilder();
        int depth = 0;
        boolean str = false, esc = false;
        for (char ch : t.toCharArray()) {
            if (str) {
                b.append(ch);
                if (esc) esc = false; else if (ch == '\\') esc = true; else if (ch == '"') str = false;
                continue;
            }
            switch (ch) {
                case '"' -> { str = true; b.append(ch); }
                case '{', '[' -> { b.append(ch).append('\n').append("  ".repeat(++depth)); }
                case '}', ']' -> { b.append('\n').append("  ".repeat(Math.max(0, --depth))).append(ch); }
                case ',' -> b.append(ch).append('\n').append("  ".repeat(depth));
                case ':' -> b.append(": ");
                default -> { if (!Character.isWhitespace(ch)) b.append(ch); }
            }
        }
        return b.toString();
    }

    private static final class RequestTab implements ExtensionProvidedHttpRequestEditor {
        private final LiveCrypto live;
        private final View view;
        private final boolean editable;
        private HttpRequestResponse current;
        private String shown = "";

        RequestTab(LiveCrypto live, boolean editable) {
            this.live = live;
            this.editable = editable;
            this.view = new View(editable);
        }

        @Override public HttpRequest getRequest() {
            if (!isModified()) return current.request();
            try {
                return live.reencrypt(current.request(), view.plain.getText());
            } catch (Exception e) {
                view.status.setText("✖ No se pudo recifrar: " + e.getMessage());
                return current.request();
            }
        }

        @Override public void setRequestResponse(HttpRequestResponse rr) {
            current = rr;
            LiveCrypto.Decrypted d = live.decryptRequest(rr.request());
            view.show(d, "(No se pudo descifrar el request. Si es del gatekeeper, carga su llave privada de QA en la pestaña Cifrado.)");
            shown = view.plain.getText();
        }

        @Override public boolean isEnabledFor(HttpRequestResponse rr) {
            return rr != null && rr.request() != null && live.applies(rr.request());
        }

        @Override public String caption() { return CAPTION; }
        @Override public Component uiComponent() { return view.root; }
        @Override public Selection selectedData() { return null; }
        @Override public boolean isModified() { return editable && current != null && !view.plain.getText().equals(shown); }
    }

    private static final class ResponseTab implements ExtensionProvidedHttpResponseEditor {
        private final LiveCrypto live;
        private final View view = new View(false);
        private HttpRequestResponse current;

        ResponseTab(LiveCrypto live) { this.live = live; }

        @Override public HttpResponse getResponse() { return current.response(); }

        @Override public void setRequestResponse(HttpRequestResponse rr) {
            current = rr;
            view.show(live.decryptResponse(rr.request(), rr.response()), "(La respuesta no venía cifrada o no se conoce la llave del request.)");
        }

        @Override public boolean isEnabledFor(HttpRequestResponse rr) {
            return rr != null && rr.request() != null && rr.response() != null && live.envFor(rr.request()) != null
                    && (live.applies(rr.request()) || rr.request().hasHeader(LiveCrypto.ENCRYPT_HEADER));
        }

        @Override public String caption() { return CAPTION; }
        @Override public Component uiComponent() { return view.root; }
        @Override public Selection selectedData() { return null; }
        @Override public boolean isModified() { return false; }
    }
}
