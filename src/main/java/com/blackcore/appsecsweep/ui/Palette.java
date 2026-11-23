package com.blackcore.appsecsweep.ui;

import com.blackcore.appsecsweep.core.Result.Verdict;

import java.awt.*;

/** Colores y tipografía comunes. */
final class Palette {
    private Palette() {}

    static final Color RED = new Color(0xD64545);
    static final Color YELLOW = new Color(0xE0A100);
    static final Color GREEN = new Color(0x2E9E5B);
    static final Color GRAY = new Color(0x8A94A6);
    static final Color ORANGE = new Color(0xE07B39);
    static final Color BLUE = new Color(0x3B82C4);

    static final Color INK = new Color(0x1F2633);
    static final Color MUTED = new Color(0x6B7280);
    static final Color LINE = new Color(0xE3E7EE);
    static final Color PAPER = Color.WHITE;
    static final Color HEADER_BG = new Color(0x1F2A44);

    static Color strong(Verdict v) {
        return switch (v) {
            case FALLA -> RED;
            case REVISAR -> YELLOW;
            case CONTROL_OK -> GREEN;
            case INFO -> GRAY;
            case ERROR_ENVIO -> ORANGE;
            case BASE -> BLUE;
        };
    }

    /** Tinte suave para fondos de fila/celda. */
    static Color soft(Verdict v) {
        return switch (v) {
            case FALLA -> new Color(0xFBE1E1);
            case REVISAR -> new Color(0xFFF3CC);
            case CONTROL_OK -> new Color(0xDDF3E5);
            case INFO -> new Color(0xEEF0F4);
            case ERROR_ENVIO -> new Color(0xFCE6D7);
            case BASE -> new Color(0xDCEAF7);
        };
    }

    static Color method(String m) {
        return switch (m) {
            case "GET" -> new Color(0x2E9E5B);
            case "POST" -> new Color(0x3B82C4);
            case "PUT", "PATCH" -> new Color(0xE0A100);
            case "DELETE" -> new Color(0xD64545);
            default -> new Color(0x6B7280);
        };
    }

    static Font font(int style, float size) { return new Font(Font.SANS_SERIF, style, Math.round(size)); }
}
