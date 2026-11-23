package com.blackcore.appsecsweep.modules;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Puntos de inserción definidos por el usuario:
 * - Marcadores §valor§ (como en Intruder) en la URL, cabeceras o cuerpo (JSON, form, XML, texto).
 * - O el texto seleccionado en el editor al hacer clic derecho.
 * Cuando hay marcadores, el fuzzing de valores se hace SOLO en esos puntos, codificando el payload según el contexto.
 */
public final class Markers {

    public static final char MARK = '§'; // §

    public enum Where { URL, HEADER, BODY_FORM, BODY_JSON_STRING, BODY_JSON_RAW, BODY_RAW }

    public record Point(int index, int start, int end, String original, Where where) {
        public String label() {
            String w = switch (where) {
                case URL -> "URL"; case HEADER -> "cabecera"; case BODY_FORM -> "form";
                case BODY_JSON_STRING -> "JSON texto"; case BODY_JSON_RAW -> "JSON valor"; case BODY_RAW -> "cuerpo";
            };
            String o = original.length() > 24 ? original.substring(0, 24) + "…" : original;
            return "§" + index + " " + w + " [" + o + "]";
        }
    }

    /** Request limpio (sin marcadores) + puntos. Las posiciones son índices de bytes (ISO-8859-1). */
    public final HttpRequest clean;
    public final String raw;
    public final List<Point> points;
    private final HttpService service;

    private Markers(HttpRequest clean, String raw, List<Point> points, HttpService service) {
        this.clean = clean;
        this.raw = raw;
        this.points = points;
        this.service = service;
    }

    public boolean isEmpty() { return points.isEmpty(); }

    /**
     * @param selection {inicio, fin} en bytes del request seleccionado en el editor, o null.
     * @return marcadores encontrados (puede estar vacío; clean = request sin marcadores)
     */
    public static Markers extract(HttpRequest req, int[] selection) {
        String s = new String(req.toByteArray().getBytes(), StandardCharsets.ISO_8859_1);
        List<int[]> ranges = new ArrayList<>();
        StringBuilder out = new StringBuilder();
        int open = -1;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == MARK) {
                // § en UTF-8 llega como 0xC2 0xA7: se elimina también el 0xC2
                if (out.length() > 0 && out.charAt(out.length() - 1) == 'Â') out.setLength(out.length() - 1);
                if (open < 0) open = out.length();
                else { ranges.add(new int[]{open, out.length()}); open = -1; }
                continue;
            }
            out.append(ch);
        }
        String clean = out.toString();
        if (ranges.isEmpty() && selection != null && selection[1] > selection[0] && selection[1] <= clean.length())
            ranges.add(selection);

        HttpRequest cleanReq = ranges.isEmpty() && open < 0 && clean.length() == s.length() ? req : build(req.httpService(), clean);
        List<Point> pts = new ArrayList<>();
        int headerEnd = clean.indexOf("\r\n\r\n");
        int firstLineEnd = clean.indexOf("\r\n");
        String ct = String.valueOf(cleanReq.headerValue("Content-Type")).toLowerCase(Locale.ROOT);
        int n = 1;
        for (int[] r : ranges) {
            Where w;
            if (firstLineEnd < 0 || r[0] < firstLineEnd) w = Where.URL;
            else if (headerEnd < 0 || r[0] < headerEnd) w = Where.HEADER;
            else if (ct.contains("x-www-form-urlencoded")) w = Where.BODY_FORM;
            else if (ct.contains("json") || looksJson(clean.substring(headerEnd + 4)))
                w = r[0] > 0 && clean.charAt(r[0] - 1) == '"' ? Where.BODY_JSON_STRING : Where.BODY_JSON_RAW;
            else w = Where.BODY_RAW;
            pts.add(new Point(n++, r[0], r[1], utf8(clean.substring(r[0], r[1])), w));
        }
        return new Markers(cleanReq, clean, pts, req.httpService());
    }

    private static boolean looksJson(String body) {
        String t = body.trim();
        return t.startsWith("{") || t.startsWith("[");
    }

    /** Request con el punto reemplazado por el valor (ya en texto; se codifica según el contexto). */
    public HttpRequest with(Point p, String value) {
        String enc = encode(p.where(), value);
        return build(service, raw.substring(0, p.start()) + iso(enc) + raw.substring(p.end()));
    }

    /** Request con un token JSON crudo (null, [], {}, 123) en un valor JSON sin comillas. */
    public HttpRequest withRaw(Point p, String token) {
        return build(service, raw.substring(0, p.start()) + iso(token) + raw.substring(p.end()));
    }

    static String encode(Where w, String v) {
        return switch (w) {
            case URL, BODY_FORM -> URLEncoder.encode(v, StandardCharsets.UTF_8);
            case HEADER -> v.replace("\r", "").replace("\n", "");
            case BODY_JSON_STRING -> { StringBuilder b = new StringBuilder(); com.blackcore.appsecsweep.util.Json.quote(v, b); yield b.substring(1, b.length() - 1); }
            case BODY_JSON_RAW -> { StringBuilder b = new StringBuilder(); com.blackcore.appsecsweep.util.Json.quote(v, b); yield b.toString(); }
            case BODY_RAW -> v;
        };
    }

    private static String iso(String utf) { return new String(utf.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1); }
    private static String utf8(String iso) { return new String(iso.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8); }

    /** Construye el request desde texto crudo y recalcula Content-Length. */
    static HttpRequest build(HttpService service, String isoRaw) {
        HttpRequest r = HttpRequest.httpRequest(service, ByteArray.byteArray(isoRaw.getBytes(StandardCharsets.ISO_8859_1)));
        return r.withBody(r.body());
    }

    // ---------- Pruebas sobre los marcadores ----------

    public void generate(Context c, List<TestCase> out) {
        for (Point p : points) {
            String o = p.original();
            boolean header = p.where() == Where.HEADER;
            if (c.on(Profile.M_CHARS)) {
                for (String[] ch : InputMutators.chars(c.profile)) {
                    if (header && (ch[0].contains("\n") || ch[0].contains("\r") || ch[0].contains("\u0000") || ch[0].contains("\u2028") || ch[0].contains("\u0085"))) continue;
                    out.add(new TestCase(Profile.M_CHARS, "MARCADOR", p.label(), o + ch[1], with(p, o + ch[0]), Expect.PROBE,
                            "Punto marcado por el usuario").reflect(o + ch[0]));
                }
                if (c.mode == Profile.Mode.WEB || p.where() == Where.URL || p.where() == Where.BODY_FORM)
                    for (String probe : InputMutators.WEB_PROBES)
                        out.add(new TestCase(Profile.M_CHARS, "MARCADOR", p.label(), o + probe, with(p, o + probe), Expect.PROBE,
                                "Sonda de reflejo").reflect(o + probe));
                out.add(new TestCase(Profile.M_CHARS, "MARCADOR", p.label(), "(vacío)", with(p, ""), Expect.PROBE, "Valor vacío"));
                if (!header)
                    out.add(new TestCase(Profile.M_CHARS, "MARCADOR", p.label(), "A x 5000", with(p, InputMutators.LONG_VALUE), Expect.PROBE, "Valor largo"));
            }
            if (c.on(Profile.M_JSON_TYPES) && p.where() == Where.BODY_JSON_RAW) {
                String[][] tokens = {{"null", "null", "R"}, {"[]", "[] (arreglo)", "R"}, {"{}", "{} (objeto)", "R"},
                        {"true", "true", "P"}, {"0", "0", "P"}, {"-1", "-1", "P"}, {"99999999999999999999999999", "número enorme", "R"},
                        {"1e309", "1e309 (desborde)", "R"}, {"\"" + o + "\"", "\"" + o + "\" (como texto)", "P"}};
                for (String[] t : tokens)
                    out.add(new TestCase(Profile.M_JSON_TYPES, "MARCADOR", p.label(), t[1], withRaw(p, t[0]),
                            t[2].equals("R") ? Expect.REJECT : Expect.PROBE, "Tipo alterado en el punto marcado"));
            }
            if (c.on(Profile.M_ENCODED_ID)) {
                EncodedIds.Decoded d = EncodedIds.detect(p.where() == Where.URL || p.where() == Where.BODY_FORM ? InputMutators.urlDecode(o) : o);
                if (d != null)
                    for (String[] v : EncodedIds.variants(d.text()))
                        out.add(new TestCase(Profile.M_ENCODED_ID, "MARCADOR", p.label() + " [" + d.label() + "]", v[1],
                                with(p, d.encode(v[0])), Expect.PROBE, v[2]));
            }
        }
    }
}
