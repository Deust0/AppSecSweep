package com.blackcore.appsecsweep.crypto;

import java.util.Base64;

/**
 * Decodificación Base64 tolerante: acepta Base64URL (-, _) y Base64 estándar (+, /), con o sin relleno (=),
 * comillas o espacios alrededor. Los valores de x-key, x-iv y las partes del JWE llegan en Base64URL;
 * algunos clientes los mandan en Base64 estándar, así que se aceptan ambos de forma nativa.
 */
public final class B64 {
    private B64() {}

    public static byte[] dec(String s) {
        if (s == null) throw new IllegalArgumentException("Valor Base64 vacío");
        String t = s.trim();
        if (t.length() >= 2 && t.startsWith("\"") && t.endsWith("\"")) t = t.substring(1, t.length() - 1);
        StringBuilder b = new StringBuilder(t.length());
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c == '-') b.append('+');
            else if (c == '_') b.append('/');
            else if (c == '=' || Character.isWhitespace(c)) continue;
            else b.append(c);
        }
        if (b.length() % 4 == 1) throw new IllegalArgumentException("Longitud Base64 inválida (" + b.length() + " caracteres)");
        return Base64.getDecoder().decode(b.toString());
    }

    /** ¿Es texto Base64/Base64URL válido? */
    public static boolean valid(String s) {
        if (s == null || s.isBlank()) return false;
        try { dec(s); return true; } catch (IllegalArgumentException e) { return false; }
    }

    public static String url(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

    public static String std(byte[] b) { return Base64.getEncoder().encodeToString(b); }
}
