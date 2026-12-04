package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.core.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import javax.swing.SwingUtilities;

public class T5 {
  static void p(Object o){ System.out.println(o); }
  public static void main(String[] a) throws Exception {
    Fake.init();
    MontoyaApi api = Shots.api();
    MainTab[] h = new MainTab[1];
    SwingUtilities.invokeAndWait(() -> h[0] = new MainTab(api));
    MainTab tab = h[0];
    Profile pr = new Profile(); pr.modules.clear(); pr.modules.addAll(List.of(Profile.M_CHARS, Profile.M_HEADERS, Profile.M_INJECTION, Profile.M_BOUNDARY, Profile.M_METHOD));
    var pagos = Fake.req("api-qa.mibanco.test", true, "POST /api/v1/pagos HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nContent-Type: application/json\r\nAuthorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJh\r\nx-channel: APP\r\n\r\n{\"monto\":150.75,\"referencia\":\"ABC\",\"cuentaDestino\":\"2200987654\"}");
    Shots.run(tab, pr, "HU-4821 Pagos a terceros", pagos, Profile.Mode.APIM, "QA APIM", Set.of("spring"), null);
    Thread.sleep(1500);
    ResultStore store = (ResultStore) Shots.field(tab, "store");
    List<Result> all = store.all();
    List<Analysis.Group> gs = Analysis.group(all);
    p("Clasificación: " + all.size() + " resultados → " + gs.size() + " grupos (tipo de prueba + respuesta)");
    String last = "";
    for (Analysis.Group g : gs) { String m = Profile.shortName(g.module); if (!m.equals(last)) { p("  " + m); last = m; } p("     · " + g.label() + "  — " + (g.snippet.length() > 50 ? g.snippet.substring(0,50) + "…" : g.snippet)); }
    Analysis.Group chars = gs.stream().filter(g -> g.module.equals(Profile.M_CHARS) && g.verdict == Result.Verdict.CONTROL_OK).findFirst().get();
    String md = Analysis.markdown(chars, store::display);
    p("\n----- Detalle de un grupo (Markdown) -----\n" + (md.length() > 2600 ? md.substring(0, 2600) + "\n…" : md));
    Analysis.Group inj = gs.stream().filter(g -> g.verdict == Result.Verdict.FALLA && g.module.equals(Profile.M_INJECTION)).findFirst().orElse(null);
    if (inj != null) p("----- Grupo con falla -----\n" + Analysis.markdown(inj, store::display));

    // ---- Persistencia local ----
    Path dir = Paths.get(System.getProperty("user.home"), ".appsec-sweep");
    Thread.sleep(800);
    List<Path> files = new ArrayList<>(); try (var ds = Files.newDirectoryStream(dir.resolve("runs"))) { ds.forEach(files::add); }
    long bytes = 0; boolean leak = false;
    for (Path f : files) { String s = Files.readString(f); bytes += s.length(); if (s.contains("Bearer") || s.contains("2200987654") || s.contains("monto")) leak = true; }
    p("Archivos de historial: " + files.size() + " corrida(s), " + bytes / 1024 + " KB, texto legible dentro: " + (leak ? "SÍ (mal)" : "no (cifrado)") + " · llave: " + Files.exists(dir.resolve(".key")));
    SwingUtilities.invokeAndWait(() -> { store.createGroup("TS-112 Portal web"); store.move(r -> r.test.module.equals(Profile.M_METHOD), "TS-112 Portal web"); store.setAlias(all.get(1).endpoint, "Pago a terceros"); });
    Thread.sleep(1200);
    History h2 = new History(api);
    History.Loaded l = h2.load();
    Map<String, Long> byGroup = new TreeMap<>(); for (Result r : l.results()) byGroup.merge(r.group, 1L, Long::sum);
    p("Tras \"cerrar Burp\" y volver a cargar: " + l.results().size() + " resultados · por tarjeta " + byGroup + " · alias " + l.aliases()
      + " · request/response conservados: " + (l.results().get(5).rr != null && l.results().get(5).rr.response() != null)
      + " · texto plano igual: " + l.results().get(5).rr.request().bodyToString().equals(all.get(5).rr.request().bodyToString()));
    SwingUtilities.invokeAndWait(store::clearAll);
    Thread.sleep(800);
    List<Path> after = new ArrayList<>(); try (var ds = Files.newDirectoryStream(dir.resolve("runs"))) { ds.forEach(after::add); }
    p("Tras \"Borrar TODO el historial\": archivos de corridas = " + after.size() + " · resultados al recargar = " + new History(api).load().results().size());
    System.exit(0);
  }
}
