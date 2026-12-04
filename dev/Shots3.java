package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.core.*;
import javax.imageio.ImageIO;
import javax.swing.*;
import java.io.File;
import java.util.*;
import java.util.function.Predicate;

public class Shots3 {
  public static void main(String[] a) throws Exception {
    new File(Shots.OUT).mkdirs(); Fake.init();
    MontoyaApi api = Shots.api();
    MainTab[] h = new MainTab[1];
    SwingUtilities.invokeAndWait(() -> h[0] = new MainTab(api));
    MainTab tab = h[0];
    ResultStore store = (ResultStore) Shots.field(tab, "store");
    Profile p = new Profile(); p.modules.clear(); p.modules.addAll(List.of(Profile.M_CHARS, Profile.M_HEADERS, Profile.M_INJECTION, Profile.M_BOUNDARY, Profile.M_TRAVERSAL, Profile.M_METHOD));
    var pagos = Fake.req("api-qa.mibanco.test", true, "POST /api/v1/pagos?origen=APP HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nContent-Type: application/json\r\nAuthorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJh\r\nx-channel: APP\r\nx-guid: 6f1c2a7d-3b8e-4f6a-9c5d-7e9b1a3c5e7f\r\n\r\n{\"monto\":150.75,\"referencia\":\"ABC\",\"cuentaDestino\":\"2200987654\",\"cliente\":{\"identificacion\":\"1712345678\",\"nombre\":\"Ana\"}}");
    Shots.run(tab, p, "HU-4821 Pagos a terceros", pagos, Profile.Mode.APIM, "QA APIM", Set.of("spring"), null);
    Map<String,Object> hy = new LinkedHashMap<>();
    hy.put("algoritmo","AES/GCM/NoPadding"); hy.put("ubicacionCifrado","BODY_JSON_FIELD"); hy.put("campo","data");
    hy.put("llavePublicaServidor","/tmp/keys/gk-pub.pem"); hy.put("llavePrivadaServidor","/tmp/keys/gk-pkcs8.pem");
    Map<String,Object> prof = new LinkedHashMap<>(); prof.put("nombre","QA Gatekeeper"); prof.put("hosts", List.of("gk-qa.mibanco.test")); prof.put("hibrido", hy);
    Profile pg = new Profile(); pg.modules.clear(); pg.modules.addAll(List.of(Profile.M_CHARS, Profile.M_JWE));
    var gk = Fake.req("gk-qa.mibanco.test", true, "POST /gk/api/v1/transferencias HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\nContent-Type: application/json\r\n\r\n{\"cuentaOrigen\":\"2200123456\",\"monto\":20}");
    Shots.run(tab, pg, "HU-4821 Pagos a terceros", gk, Profile.Mode.MICRO, "QA Gatekeeper", Set.of("spring"), Environment.fromMap(prof));
    Thread.sleep(1500);
    SwingUtilities.invokeAndWait(() -> {});
    shot(store, "20-anotada-ssti.png", r -> r.verdict == Result.Verdict.FALLA && r.test.payload.contains("{{1337*13}}"));
    shot(store, "21-anotada-sql.png", r -> r.verdict == Result.Verdict.FALLA && r.test.note.equals("SQL"));
    shot(store, "22-anotada-caracteres-ok.png", r -> r.verdict == Result.Verdict.CONTROL_OK && r.test.module.equals(Profile.M_CHARS) && r.test.param.equals("cliente.identificacion"));
    shot(store, "23-anotada-sin-authorization.png", r -> r.test.module.equals(Profile.M_HEADERS) && r.test.param.equals("Authorization") && r.test.payload.equals("(eliminada)"));
    shot(store, "24-anotada-canal.png", r -> r.test.module.equals(Profile.M_HEADERS) && r.test.param.equals("x-channel") && r.test.payload.equals("ATM"));
    shot(store, "25-anotada-traversal-ruta.png", r -> r.test.module.equals(Profile.M_TRAVERSAL) && r.test.location.equals("PATH"));
    shot(store, "26-anotada-monto-negativo.png", r -> r.test.module.equals(Profile.M_BOUNDARY) && r.test.payload.equals("-0.01"));
    shot(store, "27-anotada-gatekeeper-plano.png", r -> r.test.module.equals(Profile.M_CHARS) && r.requestPlain != null && r.test.payload.endsWith("'"));
    shot(store, "28-anotada-metodo.png", r -> r.test.module.equals(Profile.M_METHOD) && r.test.payload.equals("TRACE"));
    System.exit(0);
  }
  static void shot(ResultStore store, String name, Predicate<Result> pick) throws Exception {
    Result r = store.all().stream().filter(pick).findFirst().orElse(null);
    if (r == null) { System.out.println("sin caso para " + name); return; }
    boolean plain = r.requestPlain != null || r.responsePlain != null;
    ImageIO.write(EvidenceImage.render(r, store.baselineFor(r), store.display(r.endpoint), plain), "png", new File(Shots.OUT + name));
    System.out.println("ok " + name + " (#" + r.id + " " + r.verdict.label + ")");
  }
}
