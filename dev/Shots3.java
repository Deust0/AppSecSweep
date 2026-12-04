package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.core.*;
import javax.imageio.ImageIO;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.*;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

/**
 * Captura de evidencia sobre la ventana de Burp (v0.4.2). Requiere pantalla (p. ej. xvfb-run):
 * una ventana principal simulada hace de Burp; la ventana de evidencia se abre encima y se captura la pantalla real.
 */
public class Shots3 {
  public static void main(String[] a) throws Exception {
    new File(Shots.OUT).mkdirs(); Fake.init();
    MontoyaApi api = Shots.api();
    MainTab[] h = new MainTab[1];
    SwingUtilities.invokeAndWait(() -> {
      h[0] = new MainTab(api);
      JFrame burp = new JFrame("Burp Suite Professional v2025.12 - Temporary Project - licensed to QA");
      JTabbedPane tools = new JTabbedPane();
      for (String t : List.of("Dashboard", "Target", "Proxy", "Intruder", "Repeater", "Organizer", "Extensions")) tools.addTab(t, new JPanel());
      tools.addTab("AppSec Sweep", h[0]);
      tools.setSelectedIndex(tools.getTabCount() - 1);
      burp.setContentPane(tools);
      burp.setBounds(0, 0, 1600, 1000);
      burp.setVisible(true);
      Shots.suiteFrame = burp;
    });
    MainTab tab = h[0];
    ResultStore store = (ResultStore) Shots.field(tab, "store");
    Profile p = new Profile(); p.modules.clear(); p.modules.addAll(List.of(Profile.M_CHARS, Profile.M_HEADERS, Profile.M_INJECTION, Profile.M_BOUNDARY, Profile.M_TRAVERSAL, Profile.M_METHOD));
    var pagos = Fake.req("api-qa.mibanco.test", true, "POST /api/v1/pagos?origen=APP HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nContent-Type: application/json\r\nAuthorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJh\r\nx-channel: APP\r\nx-guid: 6f1c2a7d-3b8e-4f6a-9c5d-7e9b1a3c5e7f\r\n\r\n{\"monto\":150.75,\"referencia\":\"ABC\",\"cuentaDestino\":\"2200987654\",\"cliente\":{\"identificacion\":\"1712345678\",\"nombre\":\"Ana\"}}");
    Shots.run(tab, p, "HU-4821 Pagos a terceros", pagos, Profile.Mode.APIM, "QA APIM", Set.of("spring"), null);
    Thread.sleep(1500);
    SwingUtilities.invokeAndWait(() -> {});
    ToolActions actions = new ToolActions(api, tab, store);
    shot(api, store, actions, "20-burp-ssti.png", r -> r.verdict == Result.Verdict.FALLA && r.test.payload.contains("{{1337*13}}"));
    shot(api, store, actions, "21-burp-sql.png", r -> r.verdict == Result.Verdict.FALLA && r.test.note.equals("SQL"));
    shot(api, store, actions, "22-burp-caracteres-ok.png", r -> r.verdict == Result.Verdict.CONTROL_OK && r.test.module.equals(Profile.M_CHARS) && r.test.param.equals("cliente.identificacion"));
    shot(api, store, actions, "23-burp-sin-authorization.png", r -> r.test.module.equals(Profile.M_HEADERS) && r.test.param.equals("Authorization") && r.test.payload.equals("(eliminada)"));
    shot(api, store, actions, "26-burp-monto-negativo.png", r -> r.test.module.equals(Profile.M_BOUNDARY) && r.test.payload.equals("-0.01"));
    System.exit(0);
  }

  static void shot(MontoyaApi api, ResultStore store, ToolActions actions, String name, Predicate<Result> pick) throws Exception {
    Result r = store.all().stream().filter(pick).findFirst().orElse(null);
    if (r == null) { System.out.println("sin caso para " + name); return; }
    CompletableFuture<BufferedImage> img = new CompletableFuture<>();
    MessageWindow[] w = new MessageWindow[1];
    SwingUtilities.invokeAndWait(() -> w[0] = MessageWindow.open(api, store, actions, List.of(r), 0));
    Thread.sleep(400);
    SwingUtilities.invokeAndWait(() -> w[0].burpShot(img::complete));
    ImageIO.write(img.get(10, TimeUnit.SECONDS), "png", new File(Shots.OUT + name));
    SwingUtilities.invokeAndWait(() -> SwingUtilities.getWindowAncestor(w[0]).dispose());
    System.out.println("ok " + name + " (#" + r.id + " " + r.verdict.label + ")");
  }
}
