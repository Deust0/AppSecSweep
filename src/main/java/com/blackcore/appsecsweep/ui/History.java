package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.persistence.PersistedObject;
import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.util.Json;

import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Historial persistente LOCAL: se guarda dentro del archivo del proyecto de Burp (extensionData).
 * - No escribe archivos propios ni envía nada fuera de Burp.
 * - En un proyecto temporal de Burp vive solo en memoria y desaparece al cerrar Burp.
 * - "Borrar historial" elimina resultados, tarjetas y alias del proyecto.
 */
final class History {

    private static final String RESULTS = "asw_results";
    private static final String META = "asw_meta";

    private final MontoyaApi api;
    private final ExecutorService io = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "appsec-sweep-history");
        t.setDaemon(true);
        return t;
    });

    History(MontoyaApi api) { this.api = api; }

    private PersistedObject root() { return api.persistence().extensionData(); }

    private PersistedObject child(String name) {
        PersistedObject r = root();
        PersistedObject c = r.getChildObject(name);
        if (c == null) {
            c = PersistedObject.persistedObject();
            r.setChildObject(name, c);
        }
        return c;
    }

    static String key(int id) { return String.format("r%09d", id); }

    // ---------- Escritura (en segundo plano) ----------

    void save(Result r) {
        io.submit(() -> {
            try {
                PersistedObject o = PersistedObject.persistedObject();
                o.setString("module", r.test.module);
                o.setString("location", r.test.location);
                o.setString("param", r.test.param);
                o.setString("payload", r.test.payload);
                o.setString("expect", r.test.expect.name());
                o.setString("contract", r.test.contract.name());
                o.setString("note", r.test.note);
                o.setString("endpoint", r.endpoint);
                o.setString("host", r.host);
                o.setString("mode", r.mode);
                o.setString("env", r.environment);
                o.setString("verdict", r.verdict.name());
                o.setString("reason", r.reason);
                o.setString("validation", r.validation);
                o.setString("group", r.group);
                o.setInteger("id", r.id);
                o.setInteger("run", r.run);
                o.setInteger("status", r.status);
                o.setInteger("length", r.length);
                o.setLong("ms", r.timeMs);
                o.setLong("ts", r.timestamp);
                if (r.requestPlain != null) o.setString("reqPlain", r.requestPlain);
                if (r.responsePlain != null) o.setString("respPlain", r.responsePlain);
                if (r.rr != null) o.setHttpRequestResponse("rr", r.rr);
                child(RESULTS).setChildObject(key(r.id), o);
            } catch (Throwable t) {
                api.logging().logToError("[AppSec Sweep] No se pudo guardar el resultado #" + r.id + ": " + t.getClass().getSimpleName());
            }
        });
    }

    void updateGroup(Collection<Result> rs) {
        List<Result> copy = new ArrayList<>(rs);
        io.submit(() -> {
            PersistedObject res = child(RESULTS);
            for (Result r : copy) {
                PersistedObject o = res.getChildObject(key(r.id));
                if (o != null) o.setString("group", r.group);
            }
        });
    }

    void delete(Collection<Result> rs) {
        List<Integer> ids = rs.stream().map(r -> r.id).toList();
        io.submit(() -> {
            PersistedObject res = child(RESULTS);
            for (int id : ids) res.deleteChildObject(key(id));
        });
    }

    void saveMeta(List<String> groups, Map<String, String> aliases) {
        List<Object> g = new ArrayList<>(groups);
        Map<String, Object> a = new LinkedHashMap<>(aliases);
        io.submit(() -> {
            PersistedObject meta = child(META);
            meta.setString("groups", Json.write(g));
            meta.setString("aliases", Json.write(a));
        });
    }

    /** Borra todo lo persistido por la extensión en el proyecto. */
    void clearAll() {
        io.submit(() -> {
            PersistedObject r = root();
            r.deleteChildObject(RESULTS);
            r.deleteChildObject(META);
        });
    }

    // ---------- Lectura ----------

    record Loaded(List<Result> results, List<String> groups, Map<String, String> aliases) {}

    @SuppressWarnings("unchecked")
    Loaded load() {
        List<Result> out = new ArrayList<>();
        List<String> groups = new ArrayList<>();
        Map<String, String> aliases = new LinkedHashMap<>();
        try {
            PersistedObject meta = root().getChildObject(META);
            if (meta != null) {
                if (meta.getString("groups") != null && Json.parse(meta.getString("groups")) instanceof List<?> l)
                    for (Object o : l) groups.add(String.valueOf(o));
                if (meta.getString("aliases") != null && Json.parse(meta.getString("aliases")) instanceof Map<?, ?> m)
                    ((Map<String, Object>) m).forEach((k, v) -> aliases.put(k, String.valueOf(v)));
            }
            PersistedObject res = root().getChildObject(RESULTS);
            if (res != null) {
                List<String> keys = new ArrayList<>(res.childObjectKeys());
                Collections.sort(keys);
                for (String k : keys) {
                    PersistedObject o = res.getChildObject(k);
                    if (o == null) continue;
                    try { out.add(toResult(o)); } catch (Exception ignored) { }
                }
            }
        } catch (Throwable t) {
            api.logging().logToError("[AppSec Sweep] No se pudo cargar el historial: " + t.getClass().getSimpleName());
        }
        return new Loaded(out, groups, aliases);
    }

    private static Result toResult(PersistedObject o) {
        HttpRequestResponse rr = o.getHttpRequestResponse("rr");
        TestCase t = new TestCase(nz(o.getString("module")), nz(o.getString("location")), nz(o.getString("param")),
                nz(o.getString("payload")), rr == null ? null : rr.request(), TestCase.Expect.valueOf(nz(o.getString("expect"), "PROBE")), nz(o.getString("note")));
        t.contract = TestCase.Contract.valueOf(nz(o.getString("contract"), "NA"));
        Result r = new Result();
        r.test = t;
        r.rr = rr;
        r.id = intOr(o.getInteger("id"));
        r.run = intOr(o.getInteger("run"));
        r.status = intOr(o.getInteger("status"));
        r.length = intOr(o.getInteger("length"));
        r.timeMs = o.getLong("ms") == null ? 0 : o.getLong("ms");
        r.timestamp = o.getLong("ts") == null ? 0 : o.getLong("ts");
        r.endpoint = nz(o.getString("endpoint"));
        r.host = nz(o.getString("host"));
        r.mode = nz(o.getString("mode"));
        r.environment = nz(o.getString("env"));
        r.verdict = Result.Verdict.valueOf(nz(o.getString("verdict"), "INFO"));
        r.reason = nz(o.getString("reason"));
        r.validation = nz(o.getString("validation"));
        r.group = nz(o.getString("group"), "Sin asignar");
        r.requestPlain = o.getString("reqPlain");
        r.responsePlain = o.getString("respPlain");
        return r;
    }

    private static String nz(String s) { return s == null ? "" : s; }
    private static String nz(String s, String d) { return s == null || s.isEmpty() ? d : s; }
    private static int intOr(Integer i) { return i == null ? 0 : i; }

    void shutdown() { io.shutdown(); }
}
