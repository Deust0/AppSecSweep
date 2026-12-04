package com.blackcore.appsecsweep.core;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.List;

/** Una prueba a ejecutar: request (lógico, en texto plano) + qué se espera. */
public final class TestCase {

    public enum Expect {
        /** Debe rechazarse (4xx / redirección a login). Si se acepta, es una falla. */
        REJECT,
        /** Es válido según el contrato; debería aceptarse. */
        ACCEPT,
        /** Sin expectativa clara: se compara con la línea base. */
        PROBE,
        /** Descubrimiento: el recurso NO debería existir o estar expuesto. */
        NOT_EXPOSED
    }

    public enum Contract { CONFORME, NO_CONFORME, NA }

    public final String module;
    public final String location;
    public final String param;
    public final String payload;
    /** Request lógico (texto plano). La capa de transporte lo cifra si hay gatekeeper. */
    public final HttpRequest request;
    public final Expect expect;
    public final String note;

    public Contract contract = Contract.NA;
    /** Valor que se busca reflejado en la respuesta (puede ser null). */
    public String reflectionProbe;
    /** Si no es null, se envía tal cual (ya está en formato de cable; no se cifra). */
    public HttpRequest wireOverride;
    /** Descubrimiento: marcadores que confirman el recurso y si es sensible. */
    public List<String> markers = List.of();
    public boolean sensitive;
    /** Descubrimiento: firma de la respuesta "no encontrado" del servidor. */
    public Classifier.Baseline soft404;
    /** Indicadores de vulnerabilidad: texto en la respuesta, "header:<nombre>" o "location:<texto>". */
    public List<String> indicators = List.of();
    /** Híbrido: sesión (llave/IV) con la que se armó wireOverride, para descifrar su respuesta. */
    public com.blackcore.appsecsweep.crypto.Hybrid.Session session;
    /** Endpoint con el que se agrupa en el resumen (null = el del request base). */
    public String endpointOverride;

    public TestCase(String module, String location, String param, String payload, HttpRequest request,
                    Expect expect, String note) {
        this.module = module;
        this.location = location;
        this.param = param;
        this.payload = payload;
        this.request = request;
        this.expect = expect;
        this.note = note;
    }

    public TestCase contract(Contract c) { this.contract = c; return this; }
    public TestCase reflect(String v) { this.reflectionProbe = v; return this; }
    public TestCase wire(HttpRequest w) { this.wireOverride = w; return this; }
    public TestCase indicators(List<String> i) { this.indicators = i; return this; }
}
