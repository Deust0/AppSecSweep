package com.blackcore.appsecsweep.crypto;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Consumer;

/**
 * Registro del proceso criptográfico de un mensaje (cifrar / descifrar), paso a paso:
 * protected header, iv, ciphertext, tag, envoltura RSA, formato de la llave AES y validaciones.
 * Las líneas se envían al log de Burp (Extensions → AppSec Sweep → Output) y se muestran en la pestaña de descifrado.
 * La llave AES nunca se escribe: solo su longitud, formato y huella SHA-256 (para comparar con el backend).
 */
public final class CryptoLog {

    /** Destino global (log de Burp). null = solo en memoria. */
    private static volatile Consumer<String> sink;
    /** Registro detallado activado (pestaña Cifrado). */
    private static volatile boolean enabled = true;

    public static void setSink(Consumer<String> s) { sink = s; }
    public static void setEnabled(boolean e) { enabled = e; }
    public static boolean enabled() { return enabled; }

    private final String title;
    private final List<String> lines = new ArrayList<>();
    private boolean warnings;

    public CryptoLog(String title) { this.title = title; }

    /** Registro que no se publica (pruebas internas). */
    public static CryptoLog silent() { return new CryptoLog(null); }

    public CryptoLog add(String line) { lines.add(line); return this; }

    public CryptoLog warn(String line) { warnings = true; lines.add("⚠ " + line); return this; }

    public CryptoLog ok(String line) { lines.add("✔ " + line); return this; }

    public boolean hasWarnings() { return warnings; }

    public List<String> lines() { return Collections.unmodifiableList(lines); }

    public String text() {
        StringBuilder b = new StringBuilder();
        if (title != null) b.append("== ").append(title).append(" ==\n");
        for (String l : lines) b.append(l).append('\n');
        return b.toString();
    }

    /** Publica en el log de Burp (si hay destino y está activado). */
    public void flush() {
        Consumer<String> s = sink;
        if (title == null || s == null || !enabled || lines.isEmpty()) return;
        s.accept("[AppSec Sweep · cifrado] " + text().trim());
    }

    /** Huella corta de una llave: nunca se registra la llave en claro. */
    public static String fingerprint(byte[] key) {
        if (key == null) return "(sin llave)";
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(key);
            return key.length + " bytes · SHA-256 " + HexFormat.of().formatHex(h, 0, 8);
        } catch (Exception e) {
            return key.length + " bytes";
        }
    }
}
