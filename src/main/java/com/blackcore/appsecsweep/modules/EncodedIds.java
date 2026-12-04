package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;
import com.blackcore.appsecsweep.util.Json;

import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Detecta identificadores codificados (Base64, Base64URL, hex, GID "gid://app/Modelo/123")
 * en query, form, cookies, JSON y ruta. Los decodifica, altera el número interno y los recodifica
 * con el mismo formato para probar IDOR sobre IDs "opacos".
 */
public final class EncodedIds {
    private EncodedIds() {}

    public enum Kind { BASE64, BASE64URL, HEX, PLAIN_GID }

    /** Valor decodificado y cómo volver a codificarlo. */
    public record Decoded(Kind kind, String text, boolean padded) {
        public String encode(String newText) {
            byte[] b = newText.getBytes(StandardCharsets.UTF_8);
            return switch (kind) {
                case BASE64 -> padded ? Base64.getEncoder().encodeToString(b) : Base64.getEncoder().withoutPadding().encodeToString(b);
                case BASE64URL -> padded ? Base64.getUrlEncoder().encodeToString(b) : Base64.getUrlEncoder().withoutPadding().encodeToString(b);
                case HEX -> { StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x)); yield s.toString(); }
                case PLAIN_GID -> newText;
            };
        }
        public String label() {
            return switch (kind) { case BASE64 -> "Base64"; case BASE64URL -> "Base64URL"; case HEX -> "Hex"; case PLAIN_GID -> "GID"; };
        }
    }

    private static final Pattern B64 = Pattern.compile("[A-Za-z0-9+/]{8,}={0,2}");
    private static final Pattern B64URL = Pattern.compile("[A-Za-z0-9_-]{8,}={0,2}");
    private static final Pattern HEX = Pattern.compile("(?:[0-9a-fA-F]{2}){6,}");
    private static final Pattern GID = Pattern.compile("(?i)gid://[^/]+/[^/]+/.+");
    private static final Pattern DIGITS = Pattern.compile("\\d+");

    /** Devuelve el valor decodificado si parece un identificador codificado con un número dentro; si no, null. */
    public static Decoded detect(String value) {
        if (value == null) return null;
        String v = value.trim();
        if (v.length() < 8 || v.length() > 2048) return null;
        if (GID.matcher(v).matches() && DIGITS.matcher(v).find()) return new Decoded(Kind.PLAIN_GID, v, false);
        if (v.matches("\\d+") || v.matches("[0-9a-fA-F-]{36}")) return null; // número o UUID planos: los cubre otro módulo
        if (HEX.matcher(v).matches()) {
            String t = printable(hex(v));
            if (t != null && DIGITS.matcher(t).find()) return new Decoded(Kind.HEX, t, false);
        }
        boolean padded = v.endsWith("=");
        if (B64URL.matcher(v).matches() && (v.contains("-") || v.contains("_") || !v.matches(".*[+/].*"))) {
            String t = printable(tryDecode(v, Base64.getUrlDecoder()));
            if (t != null && DIGITS.matcher(t).find())
                return new Decoded(v.contains("-") || v.contains("_") ? Kind.BASE64URL : Kind.BASE64, t, padded);
        }
        if (B64.matcher(v).matches()) {
            String t = printable(tryDecode(v, Base64.getDecoder()));
            if (t != null && DIGITS.matcher(t).find()) return new Decoded(Kind.BASE64, t, padded);
        }
        return null;
    }

    private static byte[] tryDecode(String v, Base64.Decoder d) {
        try {
            String s = v.replace("=", "");
            int pad = (4 - s.length() % 4) % 4;
            if (pad == 3) return null;
            return d.decode(s + "=".repeat(pad));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static byte[] hex(String v) {
        byte[] b = new byte[v.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(v.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    /** UTF-8 válido, imprimible y con al menos una letra o dígito. */
    private static String printable(byte[] b) {
        if (b == null || b.length < 4) return null;
        String s;
        try {
            s = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(java.nio.ByteBuffer.wrap(b)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
        for (char ch : s.toCharArray()) if (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r') return null;
        return s.matches("(?s).*[A-Za-z0-9].*") ? s : null;
    }

    /** Variantes del texto decodificado: identidad, número ±1, 0, y una inyección de comilla. */
    public static List<String[]> variants(String decoded) {
        List<String[]> out = new ArrayList<>(); // {nuevoTexto, etiqueta, nota}
        out.add(new String[]{decoded, "(sin cambios, recodificado)", "Identidad"});
        Matcher m = DIGITS.matcher(decoded);
        int start = -1, end = -1;
        while (m.find()) { start = m.start(); end = m.end(); } // último número (típicamente el ID)
        if (start >= 0) {
            String num = decoded.substring(start, end);
            java.math.BigInteger n = new java.math.BigInteger(num);
            for (java.math.BigInteger x : List.of(n.add(java.math.BigInteger.ONE), n.subtract(java.math.BigInteger.ONE),
                    java.math.BigInteger.ONE, java.math.BigInteger.ZERO)) {
                if (x.signum() < 0 || x.equals(n)) continue;
                String t = decoded.substring(0, start) + x + decoded.substring(end);
                out.add(new String[]{t, t, "ID alterado"});
            }
        }
        out.add(new String[]{decoded + "'", decoded + "'", "Inyección dentro del valor decodificado"});
        return out;
    }

    public static void generate(Context c, List<TestCase> out) {
        if (!c.on(Profile.M_ENCODED_ID) || (c.markers != null && !c.markers.isEmpty())) return;
        HttpRequest base = c.base;

        for (ParsedHttpParameter prm : base.parameters()) {
            HttpParameterType type = prm.type();
            if (type != HttpParameterType.URL && type != HttpParameterType.BODY && type != HttpParameterType.COOKIE) continue;
            String raw = type == HttpParameterType.COOKIE ? prm.value() : InputMutators.urlDecode(prm.value());
            Decoded d = detect(raw);
            if (d == null) continue;
            String loc = type == HttpParameterType.URL ? "QUERY" : type == HttpParameterType.BODY ? "FORM" : "COOKIE";
            add(out, loc, prm.name(), d, enc -> base.withUpdatedParameters(InputMutators.param(type, prm.name(), enc)));
        }

        if (c.json != null) {
            List<List<Object>> leaves = new ArrayList<>();
            Json.leafPaths(c.json, new ArrayList<>(), leaves);
            for (List<Object> path : leaves) {
                if (!(Json.get(c.json, path) instanceof String s)) continue;
                Decoded d = detect(s);
                if (d == null) continue;
                add(out, "JSON", Json.pathToString(path), d, enc -> base.withBody(Json.write(Json.with(c.json, path, enc))));
            }
        }

        String full = base.path();
        int q = full.indexOf('?');
        String path = q >= 0 ? full.substring(0, q) : full;
        String query = q >= 0 ? full.substring(q) : "";
        String[] seg = path.split("/", -1);
        for (int i = 0; i < seg.length; i++) {
            Decoded d = detect(InputMutators.urlDecode(seg[i]));
            if (d == null || d.kind() == Kind.PLAIN_GID) continue;
            final int idx = i;
            add(out, "PATH", "segmento " + i, d, enc -> {
                String[] copy = seg.clone();
                copy[idx] = enc;
                return base.withPath(String.join("/", copy) + query);
            });
        }
    }

    private static void add(List<TestCase> out, String loc, String param, Decoded d, Function<String, HttpRequest> build) {
        for (String[] v : variants(d.text())) {
            String enc = d.encode(v[0]);
            out.add(new TestCase(Profile.M_ENCODED_ID, loc, param + " [" + d.label() + "]", v[1], build.apply(enc),
                    Expect.PROBE, v[2]).reflect(null));
        }
    }
}
