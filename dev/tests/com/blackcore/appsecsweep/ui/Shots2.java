package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.core.*;
import javax.swing.*;
import javax.swing.tree.*;
import java.awt.*;
import java.util.*;
import java.util.List;

public class Shots2 {
  public static void main(String[] a) throws Exception {
    new java.io.File(Shots.OUT).mkdirs(); Fake.init();
    UIManager.setLookAndFeel("javax.swing.plaf.nimbus.NimbusLookAndFeel");
    MontoyaApi api = Shots.api();
    MainTab[] h = new MainTab[1];
    SwingUtilities.invokeAndWait(() -> h[0] = new MainTab(api));
    MainTab tab = h[0];
    ResultStore store = (ResultStore) Shots.field(tab, "store");
    // Perfil de cifrado híbrido
    Map<String,Object> hy = new LinkedHashMap<>();
    hy.put("algoritmo","AES/GCM/NoPadding"); hy.put("bitsLlave","256"); hy.put("bytesIv","12"); hy.put("bitsTagGcm","128"); hy.put("envolturaLlave","RSA-OAEP-256");
    hy.put("codificacion","BASE64"); hy.put("nombreLlave","x-key"); hy.put("nombreIv","x-iv"); hy.put("ubicacionLlaveIv","HEADER"); hy.put("cifrarIv", false);
    hy.put("ubicacionCifrado","BODY_JSON_FIELD"); hy.put("campo","data"); hy.put("respuesta","SAME_KEY"); hy.put("campoRespuesta","");
    hy.put("llavePublicaServidor","/tmp/keys/gk-pub.pem"); hy.put("llavePrivadaCliente","/tmp/keys/cli-pkcs8.pem"); hy.put("llavePrivadaServidor","/tmp/keys/gk-pkcs8.pem");
    Map<String,Object> prof = new LinkedHashMap<>(); prof.put("nombre","QA Gatekeeper pagos"); prof.put("hosts", List.of("gk-qa.mibanco.test")); prof.put("rutas", List.of("/gk/"));
    prof.put("cabeceras", Map.of("x-api-key","${env:ASW_QA_API_KEY}")); prof.put("hibrido", hy);
    Map<String,Object> prof2 = new LinkedHashMap<>(prof); prof2.put("nombre","QA APIM (JWE)"); prof2.remove("hibrido"); prof2.put("jwe", Map.of("alg","RSA-OAEP-256","enc","A256GCM","formato","JSON","campo","payload"));
    SwingUtilities.invokeAndWait(() -> store.setCryptoProfiles(List.of(prof, prof2)));
    Map<String,Object> realProf = new LinkedHashMap<>(prof); realProf.put("cabeceras", Map.of("x-api-key","QA-123"));
    Environment env = Environment.fromMap(realProf);

    Profile p = new Profile(); p.modules.clear(); p.modules.addAll(List.of(Profile.M_CHARS, Profile.M_HEADERS, Profile.M_BOUNDARY, Profile.M_INJECTION, Profile.M_METHOD, Profile.M_MASS));
    var pagos = Fake.req("api-qa.mibanco.test", true, "POST /api/v1/pagos HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nContent-Type: application/json\r\nAuthorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJh\r\nx-channel: APP\r\n\r\n{\"monto\":150.75,\"referencia\":\"ABC\",\"cuentaDestino\":\"2200987654\"}");
    Shots.run(tab, p, "HU-4821 Pagos a terceros", pagos, Profile.Mode.APIM, "QA APIM", Set.of("spring"), null);
    Profile pg = new Profile(); pg.modules.clear(); pg.modules.addAll(List.of(Profile.M_JWE, Profile.M_CHARS));
    var gk = Fake.req("gk-qa.mibanco.test", true, "POST /gk/api/v1/transferencias HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\nContent-Type: application/json\r\n\r\n{\"cuentaOrigen\":\"2200123456\",\"monto\":20}");
    Shots.run(tab, pg, "HU-4821 Pagos a terceros", gk, Profile.Mode.MICRO, "QA Gatekeeper pagos", Set.of("spring"), env);
    Thread.sleep(1600);
    SwingUtilities.invokeAndWait(() -> {});

    JTabbedPane tabs = Shots.find(tab, JTabbedPane.class);
    // Análisis por tipo
    SwingUtilities.invokeAndWait(() -> tabs.setSelectedIndex(1));
    Thread.sleep(1300);
    AnalysisPanel ap = Shots.find(tab, AnalysisPanel.class);
    JTree tree = Shots.find(ap, JTree.class);
    selectGroup(tree, "Caracteres", "Control OK");
    Thread.sleep(300);
    Shots.shot(tab, 1900, 980, "10-analisis.png");
    selectGroup(tree, "Inyecciones", "Falla");
    Thread.sleep(300);
    Shots.shot(tab, 1900, 980, "11-analisis-falla.png");
    selectModule(tree, "Gatekeeper");
    Thread.sleep(300);
    Shots.shot(tab, 1900, 980, "12-analisis-gatekeeper.png");
    // Resultados (con Corrida)
    SwingUtilities.invokeAndWait(() -> tabs.setSelectedIndex(2));
    Thread.sleep(400);
    Shots.shot(tab, 1900, 760, "13-resultados.png");
    // Ventana de evidencia
    List<Result> falla = new ArrayList<>(); for (Result r : store.all()) if (r.verdict == Result.Verdict.FALLA && r.test.module.equals(Profile.M_INJECTION)) falla.add(r);
    ResultsPanel rp = Shots.find(tab, ResultsPanel.class);
    MessageWindow[] mw = new MessageWindow[1];
    SwingUtilities.invokeAndWait(() -> mw[0] = new MessageWindow(api, store, rp.actions(), falla, 0));
    Shots.shot(mw[0], 1500, 760, "14-evidencia.png");
    List<Result> gkr = new ArrayList<>(); for (Result r : store.all()) if (r.test.module.equals(Profile.M_CHARS) && r.requestPlain != null) gkr.add(r);
    SwingUtilities.invokeAndWait(() -> { mw[0] = new MessageWindow(api, store, rp.actions(), gkr, 3); });
    JToggleButton plain = null; for (JToggleButton b : Shots.findAll(mw[0], JToggleButton.class)) if (b.getText().startsWith("Ver texto plano")) plain = b;
    final JToggleButton pb = plain; SwingUtilities.invokeAndWait(pb::doClick);
    Shots.shot(mw[0], 1500, 760, "15-evidencia-texto-plano.png");
    // Cifrado
    SwingUtilities.invokeAndWait(() -> tabs.setSelectedIndex(4));
    CryptoPanel cp = Shots.find(tab, CryptoPanel.class);
    JButton test = null; for (JButton b : Shots.findAll(cp, JButton.class)) if (b.getText().equals("Probar cifrado")) test = b;
    final JButton tb = test; SwingUtilities.invokeAndWait(tb::doClick);
    Shots.shot(tab, 1900, 1180, "16-cifrado.png");
    // Menú contextual con Burp2Confluence
    JPopupMenu rm = rp.actions().menu(List::of, e -> {}, () -> {});
    List<Component> items = new ArrayList<>(List.of(rm.getComponents()));
    JPanel m4 = Shots.menuPanel(items);
    JPanel shot = new JPanel(null); shot.setBackground(new Color(0xF2F2F2));
    SwingUtilities.invokeAndWait(() -> { m4.setBounds(15, 15, m4.getPreferredSize().width + 20, m4.getPreferredSize().height); shot.add(m4); });
    Shots.shot(shot, m4.getPreferredSize().width + 50, m4.getPreferredSize().height + 30, "17-menu.png");
    System.exit(0);
  }

  static void selectGroup(JTree tree, String module, String verdict) throws Exception {
    SwingUtilities.invokeAndWait(() -> {
      for (int i = 0; i < tree.getRowCount(); i++) tree.expandRow(i);
      for (int i = 0; i < tree.getRowCount(); i++) {
        TreePath p = tree.getPathForRow(i);
        if (p.getPathCount() < 6) continue;
        String mod = p.getPathComponent(4).toString(), g = p.getLastPathComponent().toString();
        if (mod.startsWith(module) && g.contains(verdict)) { tree.setSelectionPath(p); tree.scrollPathToVisible(p); return; }
      }
    });
  }
  static void selectModule(JTree tree, String module) throws Exception {
    SwingUtilities.invokeAndWait(() -> {
      for (int i = 0; i < tree.getRowCount(); i++) tree.expandRow(i);
      for (int i = 0; i < tree.getRowCount(); i++) {
        TreePath p = tree.getPathForRow(i);
        if (p.getPathCount() == 5 && p.getLastPathComponent().toString().startsWith(module)) { tree.setSelectionPath(p); return; }
      }
    });
  }
}
