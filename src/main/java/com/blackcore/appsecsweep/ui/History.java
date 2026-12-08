package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.PersistedObject;
import com.blackcore.appsecsweep.core.Result;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.util.Json;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermission;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Historial persistente LOCAL, independiente del proyecto de Burp:
 * - Carpeta: ~/.appsec-sweep (Windows: C:\Users\<usuario>\.appsec-sweep). Sobrevive a cerrar Burp, cambiar de proyecto
 *   o usar proyectos temporales (Burp Community).
 * - Cada registro se cifra con AES-256-GCM. La llave aleatoria vive en ~/.appsec-sweep/.key (solo lectura del usuario).
 * - Un archivo por corrida (run-000123.aswl, una línea cifrada por prueba) + meta.aswm (tarjetas, alias, perfiles de cifrado).
 * - Nada sale de la máquina. "Borrar historial" sobrescribe y elimina los archivos.
 * - Si el proyecto de Burp tiene historial de la v0.3 (extensionData), se importa una vez.
 */
final class History {

    private static final String LEGACY_RESULTS = "asw_results";
    private static final String LEGACY_META = "asw_meta";
    private static final int MAX_RESPONSE = 2 * 1024 * 1024;

    private final MontoyaApi api;
    private final Path dir;
    private final ExecutorService io = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "appsec-sweep-history");
        t.setDaemon(true);
        return t;
    });
    private final SecureRandom rng = new SecureRandom();
    private SecretKeySpec key;
    /** Corrida → resultados (para reescribir el archivo al mover/borrar). Solo se toca desde el hilo io. */
    private final Map<Integer, List<Result>> byRun = new TreeMap<>();
    private volatile String lastError;

    History(MontoyaApi api) { this(api, Paths.get(System.getProperty("user.home"), ".appsec-sweep")); }

    History(MontoyaApi api, Path dir) {
        this.api = api;
        this.dir = dir;
    }

    Path folder() { return dir; }
    String lastError() { return lastError; }

    // ---------- Llave y archivos ----------

    private synchronized SecretKeySpec key() throws IOException {
        if (key != null) return key;
        Files.createDirectories(dir.resolve("runs"));
        restrict(dir);
        Path kf = dir.resolve(".key");
        byte[] k;
        if (Files.exists(kf)) k = Base64.getDecoder().decode(Files.readString(kf).trim());
        else {
            k = new byte[32];
            rng.nextBytes(k);
            Files.writeString(kf, Base64.getEncoder().encodeToString(k), StandardOpenOption.CREATE_NEW);
            restrict(kf);
        }
        key = new SecretKeySpec(k, "AES");
        return key;
    }

    private static void restrict(Path p) {
        try {
            if (Files.isDirectory(p)) Files.setPosixFilePermissions(p, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE));
            else Files.setPosixFilePermissions(p, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows: la carpeta del perfil del usuario ya es privada por ACL
        }
    }

    private String seal(String json) throws Exception {
        byte[] iv = new byte[12];
        rng.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key(), new GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(json.getBytes(StandardCharsets.UTF_8));
        byte[] all = new byte[12 + ct.length];
        System.arraycopy(iv, 0, all, 0, 12);
        System.arraycopy(ct, 0, all, 12, ct.length);
        return Base64.getEncoder().encodeToString(all);
    }

    private String open(String line) throws Exception {
        byte[] all = Base64.getDecoder().decode(line.trim());
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, all, 0, 12));
        return new String(c.doFinal(all, 12, all.length - 12), StandardCharsets.UTF_8);
    }

    private Path runFile(int run) { return dir.resolve("runs").resolve(String.format("run-%06d.aswl", run)); }

    // ---------- Escritura (en segundo plano) ----------

    void save(Result r) {
        io.submit(() -> {
            try {
                byRun.computeIfAbsent(r.run, k -> new ArrayList<>()).add(r);
                Files.writeString(runFile(r.run), seal(Json.write(toMap(r))) + "\n", StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (Throwable t) {
                fail("guardar el resultado #" + r.id, t);
            }
        });
    }

    void updateGroup(Collection<Result> rs) {
        Set<Integer> runs = new HashSet<>();
        for (Result r : rs) runs.add(r.run);
        io.submit(() -> runs.forEach(this::rewrite));
    }

    void delete(Collection<Result> rs) {
        Set<Integer> ids = new HashSet<>();
        Set<Integer> runs = new HashSet<>();
        for (Result r : rs) { ids.add(r.id); runs.add(r.run); }
        io.submit(() -> {
            for (int run : runs) {
                List<Result> l = byRun.get(run);
                if (l != null) l.removeIf(x -> ids.contains(x.id));
                rewrite(run);
            }
        });
    }

    /** Reescribe el archivo de una corrida desde memoria (archivo temporal + reemplazo atómico). */
    private void rewrite(int run) {
        try {
            List<Result> l = byRun.getOrDefault(run, List.of());
            Path f = runFile(run);
            if (l.isEmpty()) { wipe(f); byRun.remove(run); return; }
            StringBuilder b = new StringBuilder();
            for (Result r : l) b.append(seal(Json.write(toMap(r)))).append('\n');
            Path tmp = f.resolveSibling(f.getFileName() + ".tmp");
            Files.writeString(tmp, b, StandardCharsets.UTF_8);
            Files.move(tmp, f, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (Throwable t) {
            fail("reescribir la corrida " + run, t);
        }
    }

    void saveMeta(List<String> groups, Map<String, String> aliases, List<Map<String, Object>> cryptoProfiles) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("version", "0.4");
        m.put("groups", new ArrayList<Object>(groups));
        m.put("aliases", new LinkedHashMap<String, Object>(aliases));
        m.put("cryptoProfiles", new ArrayList<Object>(cryptoProfiles));
        io.submit(() -> {
            try {
                key();
                Path f = dir.resolve("meta.aswm");
                Path tmp = dir.resolve("meta.aswm.tmp");
                Files.writeString(tmp, seal(Json.write(m)), StandardCharsets.UTF_8);
                Files.move(tmp, f, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (Throwable t) {
                fail("guardar tarjetas y configuración", t);
            }
        });
    }

    /** Guarda los flujos (cifrados igual que el historial: pueden contener tokens). */
    void saveFlows(String json) {
        io.submit(() -> {
            try {
                key();
                Path tmp = dir.resolve("flows.aswf.tmp");
                Files.writeString(tmp, seal(json), StandardCharsets.UTF_8);
                Files.move(tmp, dir.resolve("flows.aswf"), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (Throwable t) {
                fail("guardar los flujos", t);
            }
        });
    }

    /** Flujos guardados (JSON) o null. */
    String loadFlows() {
        try {
            Path f = dir.resolve("flows.aswf");
            return Files.exists(f) ? open(Files.readString(f, StandardCharsets.UTF_8)) : null;
        } catch (Throwable t) {
            fail("cargar los flujos", t);
            return null;
        }
    }

    /** Borra TODO: sobrescribe los archivos con ceros y los elimina (la llave se conserva para nuevas pruebas). */
    void clearAll() {
        io.submit(() -> {
            byRun.clear();
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir.resolve("runs"))) {
                for (Path p : ds) wipe(p);
            } catch (IOException ignored) { }
            wipe(dir.resolve("meta.aswm"));
            wipe(dir.resolve("flows.aswf"));
            try {
                PersistedObject r = api.persistence().extensionData();
                r.deleteChildObject(LEGACY_RESULTS);
                r.deleteChildObject(LEGACY_META);
            } catch (Throwable ignored) { }
        });
    }

    private static void wipe(Path p) {
        try {
            if (!Files.exists(p)) return;
            long len = Files.size(p);
            try (RandomAccessFile f = new RandomAccessFile(p.toFile(), "rw")) {
                byte[] zeros = new byte[8192];
                for (long w = 0; w < len; w += zeros.length) f.write(zeros, 0, (int) Math.min(zeros.length, len - w));
            }
            Files.delete(p);
        } catch (IOException ignored) { }
    }

    // ---------- Lectura ----------

    record Loaded(List<Result> results, List<String> groups, Map<String, String> aliases, List<Map<String, Object>> cryptoProfiles, boolean imported) {}

    @SuppressWarnings("unchecked")
    Loaded load() {
        List<Result> out = new ArrayList<>();
        List<String> groups = new ArrayList<>();
        Map<String, String> aliases = new LinkedHashMap<>();
        List<Map<String, Object>> crypto = new ArrayList<>();
        int bad = 0;
        try {
            key();
            Path meta = dir.resolve("meta.aswm");
            if (Files.exists(meta)) {
                Object m = Json.parse(open(Files.readString(meta)));
                if (m instanceof Map<?, ?> mm) {
                    if (mm.get("groups") instanceof List<?> l) for (Object o : l) groups.add(String.valueOf(o));
                    if (mm.get("aliases") instanceof Map<?, ?> a) ((Map<String, Object>) a).forEach((k, v) -> aliases.put(k, String.valueOf(v)));
                    if (mm.get("cryptoProfiles") instanceof List<?> l) for (Object o : l) if (o instanceof Map<?, ?> cm) crypto.add((Map<String, Object>) cm);
                }
            }
            List<Path> files = new ArrayList<>();
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir.resolve("runs"), "run-*.aswl")) { ds.forEach(files::add); }
            Collections.sort(files);
            for (Path f : files) {
                for (String line : Files.readAllLines(f, StandardCharsets.UTF_8)) {
                    if (line.isBlank()) continue;
                    try { out.add(fromMap((Map<String, Object>) Json.parse(open(line)))); } catch (Exception e) { bad++; }
                }
            }
        } catch (Throwable t) {
            fail("cargar el historial local", t);
        }
        boolean imported = false;
        if (out.isEmpty()) {
            Loaded legacy = loadLegacy();
            if (!legacy.results().isEmpty()) {
                out.addAll(legacy.results());
                groups.addAll(legacy.groups());
                aliases.putAll(legacy.aliases());
                for (Result r : legacy.results()) save(r);
                imported = true;
            }
        }
        out.sort(Comparator.comparingInt(r -> r.id));
        if (!imported) for (Result r : out) io.submit(() -> byRun.computeIfAbsent(r.run, k -> new ArrayList<>()).add(r));
        if (bad > 0) api.logging().logToError("[AppSec Sweep] " + bad + " registro(s) del historial no se pudieron leer (¿llave distinta o archivo dañado?).");
        return new Loaded(out, groups, aliases, crypto, imported);
    }

    // ---------- Serialización ----------

    private static Map<String, Object> toMap(Result r) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("id", new Json.Num(String.valueOf(r.id)));
        o.put("run", new Json.Num(String.valueOf(r.run)));
        o.put("group", r.group);
        o.put("endpoint", r.endpoint);
        o.put("host", r.host);
        o.put("mode", r.mode);
        o.put("env", r.environment);
        o.put("module", r.test.module);
        o.put("location", r.test.location);
        o.put("param", r.test.param);
        o.put("payload", r.test.payload);
        o.put("expect", r.test.expect.name());
        o.put("contract", r.test.contract.name());
        o.put("note", r.test.note);
        o.put("verdict", r.verdict.name());
        o.put("reason", r.reason);
        o.put("validation", r.validation);
        o.put("status", new Json.Num(String.valueOf(r.status)));
        o.put("length", new Json.Num(String.valueOf(r.length)));
        o.put("ms", new Json.Num(String.valueOf(r.timeMs)));
        o.put("ts", new Json.Num(String.valueOf(r.timestamp)));
        if (r.requestPlain != null) o.put("reqPlain", r.requestPlain);
        if (r.responsePlain != null) o.put("respPlain", r.responsePlain);
        if (r.rr != null) {
            HttpService s = r.rr.request().httpService();
            if (s != null) {
                o.put("svcHost", s.host());
                o.put("svcPort", new Json.Num(String.valueOf(s.port())));
                o.put("svcTls", s.secure());
            }
            o.put("req", Base64.getEncoder().encodeToString(r.rr.request().toByteArray().getBytes()));
            if (r.rr.response() != null) {
                byte[] b = r.rr.response().toByteArray().getBytes();
                if (b.length > MAX_RESPONSE) b = Arrays.copyOf(b, MAX_RESPONSE);
                o.put("resp", Base64.getEncoder().encodeToString(b));
            }
        }
        return o;
    }

    private static Result fromMap(Map<String, Object> o) {
        HttpRequestResponse rr = null;
        if (o.get("req") instanceof String req && o.get("svcHost") instanceof String host) {
            HttpService svc = HttpService.httpService(host, num(o.get("svcPort")), Boolean.TRUE.equals(o.get("svcTls")));
            HttpRequest rq = HttpRequest.httpRequest(svc, ByteArray.byteArray(Base64.getDecoder().decode(req)));
            HttpResponse rs = o.get("resp") instanceof String resp ? HttpResponse.httpResponse(ByteArray.byteArray(Base64.getDecoder().decode(resp))) : null;
            rr = HttpRequestResponse.httpRequestResponse(rq, rs);
        }
        TestCase t = new TestCase(str(o.get("module")), str(o.get("location")), str(o.get("param")), str(o.get("payload")),
                rr == null ? null : rr.request(), TestCase.Expect.valueOf(str(o.get("expect"), "PROBE")), str(o.get("note")));
        t.contract = TestCase.Contract.valueOf(str(o.get("contract"), "NA"));
        Result r = new Result();
        r.test = t;
        r.rr = rr;
        r.id = num(o.get("id"));
        r.run = num(o.get("run"));
        r.group = str(o.get("group"), "Sin asignar");
        r.endpoint = str(o.get("endpoint"));
        r.host = str(o.get("host"));
        r.mode = str(o.get("mode"));
        r.environment = str(o.get("env"));
        r.verdict = Result.Verdict.valueOf(str(o.get("verdict"), "INFO"));
        r.reason = str(o.get("reason"));
        r.validation = str(o.get("validation"));
        r.status = num(o.get("status"));
        r.length = num(o.get("length"));
        r.timeMs = num(o.get("ms"));
        r.timestamp = o.get("ts") instanceof Json.Num n ? Long.parseLong(n.raw()) : 0;
        r.requestPlain = o.get("reqPlain") instanceof String s ? s : null;
        r.responsePlain = o.get("respPlain") instanceof String s ? s : null;
        return r;
    }

    private static int num(Object o) {
        try { return o instanceof Json.Num n ? (int) Double.parseDouble(n.raw()) : o == null ? 0 : Integer.parseInt(String.valueOf(o)); }
        catch (NumberFormatException e) { return 0; }
    }
    private static String str(Object o) { return o == null ? "" : String.valueOf(o); }
    private static String str(Object o, String d) { return o == null || String.valueOf(o).isEmpty() ? d : String.valueOf(o); }

    // ---------- Importación desde el proyecto de Burp (v0.3) ----------

    @SuppressWarnings("unchecked")
    private Loaded loadLegacy() {
        List<Result> out = new ArrayList<>();
        List<String> groups = new ArrayList<>();
        Map<String, String> aliases = new LinkedHashMap<>();
        try {
            PersistedObject root = api.persistence().extensionData();
            PersistedObject meta = root.getChildObject(LEGACY_META);
            if (meta != null) {
                if (meta.getString("groups") != null && Json.parse(meta.getString("groups")) instanceof List<?> l)
                    for (Object o : l) groups.add(String.valueOf(o));
                if (meta.getString("aliases") != null && Json.parse(meta.getString("aliases")) instanceof Map<?, ?> m)
                    ((Map<String, Object>) m).forEach((k, v) -> aliases.put(k, String.valueOf(v)));
            }
            PersistedObject res = root.getChildObject(LEGACY_RESULTS);
            if (res != null) {
                List<String> keys = new ArrayList<>(res.childObjectKeys());
                Collections.sort(keys);
                for (String k : keys) {
                    PersistedObject o = res.getChildObject(k);
                    if (o == null) continue;
                    try { out.add(legacyResult(o)); } catch (Exception ignored) { }
                }
            }
        } catch (Throwable ignored) { }
        return new Loaded(out, groups, aliases, List.of(), false);
    }

    private static Result legacyResult(PersistedObject o) {
        HttpRequestResponse rr = o.getHttpRequestResponse("rr");
        TestCase t = new TestCase(nz(o.getString("module")), nz(o.getString("location")), nz(o.getString("param")),
                nz(o.getString("payload")), rr == null ? null : rr.request(), TestCase.Expect.valueOf(nz(o.getString("expect"), "PROBE")), nz(o.getString("note")));
        t.contract = TestCase.Contract.valueOf(nz(o.getString("contract"), "NA"));
        Result r = new Result();
        r.test = t;
        r.rr = rr;
        r.id = o.getInteger("id") == null ? 0 : o.getInteger("id");
        r.run = o.getInteger("run") == null ? 0 : o.getInteger("run");
        r.status = o.getInteger("status") == null ? 0 : o.getInteger("status");
        r.length = o.getInteger("length") == null ? 0 : o.getInteger("length");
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

    private void fail(String what, Throwable t) {
        lastError = "No se pudo " + what + ": " + t.getClass().getSimpleName();
        api.logging().logToError("[AppSec Sweep] " + lastError);
    }

    /** Espera a que se escriba todo lo pendiente (al descargar la extensión). */
    void shutdown() {
        io.shutdown();
        try { io.awaitTermination(10, TimeUnit.SECONDS); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
    }
}
