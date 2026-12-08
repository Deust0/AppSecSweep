package com.blackcore.appsecsweep.core.flow;

import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.util.Json;

import java.util.*;

/**
 * Flujo de prueba: secuencia de pasos (requests) que comparten variables, al estilo de un flujo de n8n / Postman Flows.
 * Cada paso es una plantilla de request con variables, extrae valores de su respuesta y evalúa condiciones que
 * dan un veredicto. Sirve para verificar una hipótesis concreta (IDOR, autenticación, replay, regla de negocio,
 * confirmación de inyección) siguiendo el comportamiento del backend paso a paso.
 *
 * Variables: {{nombre}} (también $VAR:nombre$). Tras cada paso N quedan {{pasoN.status}}, {{pasoN.length}} y
 * {{pasoN.body}} (cuerpo en claro, si venía cifrado).
 */
public final class Flow {

    public String name = "Nuevo flujo";
    public String description = "";
    /** Hipótesis que verifica (texto libre o la del generador automático). */
    public String hypothesis = "";
    public String host = "";
    public int port = 443;
    public boolean https = true;
    public final Map<String, String> vars = new LinkedHashMap<>();
    public final List<Step> steps = new ArrayList<>();

    /** Tipo de condición. */
    public enum CheckKind {
        /** status dentro de rangos: "200-299", "401,403". */
        STATUS_IN,
        /** 2xx (aceptado). */
        ACCEPTED,
        /** 3xx/4xx (rechazado). */
        REJECTED,
        /** El cuerpo (en claro) contiene la expresión regular. */
        BODY_MATCH,
        BODY_NOT_MATCH,
        /** Aceptado y la respuesta es equivalente a la del paso N (mismo status y cuerpo normalizado). */
        ACCEPTED_SAME_AS,
        /** Aceptado y la respuesta es distinta de la del paso N. */
        ACCEPTED_DIFFERENT_FROM,
        /** Mismo status que el paso N. */
        STATUS_SAME_AS,
        /** Status distinto del paso N. */
        STATUS_DIFFERENT_FROM
    }

    /** Condición: si se cumple, el paso recibe ese veredicto y el mensaje. */
    public static final class Check {
        public CheckKind kind = CheckKind.ACCEPTED;
        public String arg = "";
        public Result.Verdict verdict = Result.Verdict.REVISAR;
        public String message = "";

        public Check() {}
        public Check(CheckKind k, String arg, Result.Verdict v, String msg) { kind = k; this.arg = arg; verdict = v; message = msg; }

        @Override public String toString() {
            return kind + (arg.isEmpty() ? "" : "(" + arg + ")") + " → " + verdict.label;
        }
    }

    /** Extrae un valor de la respuesta a una variable. */
    public static final class Extractor {
        public String var = "";
        /** BODY (regex con grupo 1, o JSON path $.a.b[0]) · HEADER (nombre) · STATUS · LENGTH. */
        public String source = "BODY";
        public String expr = "";

        public Extractor() {}
        public Extractor(String var, String source, String expr) { this.var = var; this.source = source; this.expr = expr; }

        @Override public String toString() { return var + " ← " + source + (expr.isEmpty() ? "" : " " + expr); }
    }

    /** Alteración del cable cifrado (pasos de gatekeeper). */
    public enum WireMutation { NONE, REPLAY, JWE_TAG, JWE_IV_MISMATCH, XIV_ALTERED, NO_XKEY }

    public static final class Step {
        public String name = "Paso";
        /** Request lógico (texto plano) con variables. Líneas separadas con \n. */
        public String request = "";
        /** Cifrar con el perfil del ambiente (si aplica). */
        public boolean encrypt = true;
        /** Reenviar/alterar el cable de un paso anterior (1..N) en vez de armar uno nuevo. 0 = no. */
        public int fromStep = 0;
        public WireMutation mutation = WireMutation.NONE;
        /** Solo se ejecuta si la condición se cumple sobre el paso anterior (vacío = siempre). */
        public Check onlyIf;
        public final List<Extractor> extract = new ArrayList<>();
        public final List<Check> checks = new ArrayList<>();
        public boolean enabled = true;

        public Step() {}
        public Step(String name, String request) { this.name = name; this.request = request; }

        public String firstLine() {
            if (fromStep > 0) return "↺ cable del paso " + fromStep + (mutation == WireMutation.NONE || mutation == WireMutation.REPLAY ? "" : " · " + mutation);
            int nl = request.indexOf('\n');
            return nl < 0 ? request : request.substring(0, nl);
        }
    }

    public Flow copy() { return fromMap(toMap()); }

    // ---------- JSON ----------

    public Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("nombre", name);
        m.put("descripcion", description);
        m.put("hipotesis", hypothesis);
        m.put("host", host);
        m.put("puerto", port);
        m.put("https", https);
        m.put("variables", new LinkedHashMap<>(vars));
        List<Object> ss = new ArrayList<>();
        for (Step s : steps) {
            Map<String, Object> sm = new LinkedHashMap<>();
            sm.put("nombre", s.name);
            sm.put("request", s.request);
            sm.put("cifrar", s.encrypt);
            sm.put("activo", s.enabled);
            if (s.fromStep > 0) { sm.put("desdePaso", s.fromStep); sm.put("alteracion", s.mutation.name()); }
            if (s.onlyIf != null) sm.put("soloSi", check(s.onlyIf));
            List<Object> ex = new ArrayList<>();
            for (Extractor e : s.extract) ex.add(new LinkedHashMap<>(Map.of("variable", e.var, "fuente", e.source, "expresion", e.expr)));
            sm.put("extraer", ex);
            List<Object> cs = new ArrayList<>();
            for (Check c : s.checks) cs.add(check(c));
            sm.put("condiciones", cs);
            ss.add(sm);
        }
        m.put("pasos", ss);
        return m;
    }

    private static Map<String, Object> check(Check c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tipo", c.kind.name());
        m.put("argumento", c.arg);
        m.put("veredicto", c.verdict.name());
        m.put("mensaje", c.message);
        return m;
    }

    @SuppressWarnings("unchecked")
    public static Flow fromMap(Map<String, Object> m) {
        Flow f = new Flow();
        f.name = str(m.get("nombre"), "Flujo");
        f.description = str(m.get("descripcion"), "");
        f.hypothesis = str(m.get("hipotesis"), "");
        f.host = str(m.get("host"), "");
        f.port = num(m.get("puerto"), 443);
        f.https = !Boolean.FALSE.equals(m.get("https"));
        if (m.get("variables") instanceof Map<?, ?> v) v.forEach((k, x) -> f.vars.put(String.valueOf(k), x == null ? "" : String.valueOf(x)));
        if (m.get("pasos") instanceof List<?> l) for (Object o : l) {
            if (!(o instanceof Map<?, ?> sm0)) continue;
            Map<String, Object> sm = (Map<String, Object>) sm0;
            Step s = new Step(str(sm.get("nombre"), "Paso"), str(sm.get("request"), ""));
            s.encrypt = !Boolean.FALSE.equals(sm.get("cifrar"));
            s.enabled = !Boolean.FALSE.equals(sm.get("activo"));
            s.fromStep = num(sm.get("desdePaso"), 0);
            try { s.mutation = WireMutation.valueOf(str(sm.get("alteracion"), "NONE")); } catch (IllegalArgumentException ignored) { }
            if (sm.get("soloSi") instanceof Map<?, ?> c) s.onlyIf = checkFrom((Map<String, Object>) c);
            if (sm.get("extraer") instanceof List<?> ex) for (Object e : ex) if (e instanceof Map<?, ?> em)
                s.extract.add(new Extractor(str(em.get("variable"), ""), str(em.get("fuente"), "BODY"), str(em.get("expresion"), "")));
            if (sm.get("condiciones") instanceof List<?> cs) for (Object c : cs) if (c instanceof Map<?, ?> cm) s.checks.add(checkFrom((Map<String, Object>) cm));
            f.steps.add(s);
        }
        return f;
    }

    private static Check checkFrom(Map<String, Object> m) {
        Check c = new Check();
        try { c.kind = CheckKind.valueOf(str(m.get("tipo"), "ACCEPTED")); } catch (IllegalArgumentException ignored) { }
        c.arg = str(m.get("argumento"), "");
        try { c.verdict = Result.Verdict.valueOf(str(m.get("veredicto"), "REVISAR")); } catch (IllegalArgumentException ignored) { }
        c.message = str(m.get("mensaje"), "");
        return c;
    }

    public static String toJson(List<Flow> flows) {
        List<Object> l = new ArrayList<>();
        for (Flow f : flows) l.add(f.toMap());
        return Json.write(l);
    }

    @SuppressWarnings("unchecked")
    public static List<Flow> listFromJson(String json) {
        List<Flow> out = new ArrayList<>();
        Object o = Json.parse(json);
        if (o instanceof Map<?, ?> m) out.add(fromMap((Map<String, Object>) m));
        if (o instanceof List<?> l) for (Object x : l) if (x instanceof Map<?, ?> m) out.add(fromMap((Map<String, Object>) m));
        return out;
    }

    private static String str(Object o, String def) { return o == null ? def : String.valueOf(o); }

    private static int num(Object o, int def) {
        if (o == null) return def;
        try { return Integer.parseInt(o instanceof Json.Num n ? n.raw() : String.valueOf(o)); } catch (NumberFormatException e) { return def; }
    }

    @Override public String toString() { return name; }
}
