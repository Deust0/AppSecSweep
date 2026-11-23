package com.blackcore.appsecsweep.core;

import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpRequestResponse;

/** Resultado de una prueba ejecutada (una fila de la tabla). */
public final class Result {

    public enum Verdict {
        FALLA("✖ Falla", HighlightColor.RED, 5),
        REVISAR("⚠ Revisar", HighlightColor.YELLOW, 4),
        ERROR_ENVIO("Error de envío", HighlightColor.ORANGE, 3),
        CONTROL_OK("✔ Control OK", HighlightColor.GREEN, 2),
        INFO("ℹ Info", HighlightColor.GRAY, 1),
        BASE("Línea base", HighlightColor.CYAN, 0);

        public final String label;
        public final HighlightColor color;
        /** Para el resumen: el peor resultado define el color de la celda. */
        public final int severity;
        Verdict(String label, HighlightColor color, int severity) { this.label = label; this.color = color; this.severity = severity; }
        @Override public String toString() { return label; }
    }

    public int id;
    /** Tarjeta de seguridad / HU a la que pertenece. */
    public String group = "Sin asignar";
    public long timestamp;
    public int run;
    /** Agrupación para el resumen: "MÉTODO host/ruta" sin query. */
    public String endpoint;
    public String host;
    public String mode;
    public String environment;
    public TestCase test;
    public HttpRequestResponse rr;
    public int status;
    public int length;
    public long timeMs;
    public Verdict verdict;
    public String reason;
    public String validation;
    /** Texto plano enviado/recibido cuando hay gatekeeper JWE. */
    public String requestPlain;
    public String responsePlain;

    public String expectedLabel() {
        return switch (test.expect) {
            case REJECT -> "Rechazo";
            case ACCEPT -> "Aceptación";
            case PROBE -> "Comparar con base";
            case NOT_EXPOSED -> "No expuesto";
        };
    }

    public String contractLabel() {
        return switch (test.contract) {
            case CONFORME -> "Conforme";
            case NO_CONFORME -> "No conforme";
            case NA -> "N/A";
        };
    }

    public String evidenceNote() {
        return "[AppSec Sweep] " + validation + " | " + verdict.label + " | " + Profile.shortName(test.module) + " "
                + test.param + " = " + test.payload + " | Esperado: " + expectedLabel() + " | Obtenido: " + status
                + " | Contrato: " + contractLabel() + " | " + reason;
    }
}
