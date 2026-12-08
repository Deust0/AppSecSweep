package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.*;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.core.*;
import com.blackcore.appsecsweep.modules.*;
import javax.imageio.ImageIO;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.List;

public class Shots {
  record Resp(int code, List<HttpHeader> hs, String txt) implements HttpResponse {
    public short statusCode(){return (short)code;} public burp.api.montoya.core.ByteArray body(){return new Fake.B(txt.getBytes(StandardCharsets.UTF_8));}
    public String bodyToString(){return txt;} public List<HttpHeader> headers(){return hs;}
    public burp.api.montoya.core.ByteArray toByteArray(){ StringBuilder b=new StringBuilder("HTTP/1.1 "+code+" "+(code<300?"OK":code<500?"Bad Request":"Error")+"\r\n"); for(HttpHeader h:hs) b.append(h.name()+": "+h.value()+"\r\n"); return new Fake.B((b+"\r\n"+txt).getBytes(StandardCharsets.UTF_8)); } }
  record RR(HttpRequest request, HttpResponse response) implements HttpRequestResponse { public HttpRequestResponse withAnnotations(burp.api.montoya.core.Annotations a){return this;} }
  @SuppressWarnings("unchecked") static <T> T proxy(Class<T> c, InvocationHandler h){ return (T)Proxy.newProxyInstance(Shots.class.getClassLoader(), new Class<?>[]{c}, h); }
  static String OUT = System.getProperty("shots.out", "/home/claude/manual-img/");

  /** Como el editor de Burp: texto con scroll y campo de búsqueda abajo. */
  static JPanel editorPanel(JTextArea t, JTextField find) {
    JPanel p = new JPanel(new BorderLayout()); p.add(new JScrollPane(t), BorderLayout.CENTER);
    JPanel s = new JPanel(new BorderLayout()); s.add(new JLabel(" Search: "), BorderLayout.WEST); s.add(find, BorderLayout.CENTER);
    p.add(s, BorderLayout.SOUTH); return p;
  }

  static JTextArea editorArea() { JTextArea a = new JTextArea(); a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12)); a.setEditable(false); return a; }

  /** Envío simulado (capturas de la pestaña Flujos). */
  static java.util.function.Function<HttpRequest, burp.api.montoya.http.message.HttpRequestResponse> sender;

  /** Ventana principal simulada de Burp (para capturas con pantalla virtual). */
  static java.awt.Frame suiteFrame;

  /** Como el editor de Burp: resalta las coincidencias de la búsqueda. */
  static void search(JTextArea t, String s) {
    t.getHighlighter().removeAllHighlights();
    if (s == null || s.isEmpty()) return;
    String txt = t.getText();
    for (int i = txt.indexOf(s); i >= 0; i = txt.indexOf(s, i + 1))
      try { t.getHighlighter().addHighlight(i, i + s.length(), new javax.swing.text.DefaultHighlighter.DefaultHighlightPainter(new Color(0xFFD54F))); } catch (Exception ignored) { }
  }

  public static MontoyaApi api() {
    Map<String,String> prefs = new HashMap<>();
    Preferences pr = proxy(Preferences.class, (p,m,a) -> switch (m.getName()) { case "getString" -> prefs.get(a[0]); case "setString" -> prefs.put((String)a[0],(String)a[1]); default -> null; });
    Object ui = proxy(burp.api.montoya.ui.UserInterface.class, (p,m,a) -> {
      if (m.getName().equals("createHttpRequestEditor")) { JTextArea t = editorArea(); JTextField find = new JTextField(); JPanel ed = editorPanel(t, find);
        return proxy(burp.api.montoya.ui.editor.HttpRequestEditor.class, (p2,m2,a2) -> {
          if (m2.getName().equals("uiComponent")) return ed;
          if (m2.getName().equals("setSearchExpression")) find.setText((String) a2[0]);
          if (m2.getName().equals("setRequest")) t.setText(new String(((HttpRequest)a2[0]).toByteArray().getBytes(), StandardCharsets.UTF_8).replace("\r",""));
          if (m2.getName().equals("setSearchExpression")) search(t, (String) a2[0]);
          return null; }); }
      if (m.getName().equals("createHttpResponseEditor")) { JTextArea t = editorArea(); return proxy(burp.api.montoya.ui.editor.HttpResponseEditor.class, (p2,m2,a2) -> {
          if (m2.getName().equals("uiComponent")) return new JScrollPane(t);
          if (m2.getName().equals("setResponse")) t.setText(new String(((HttpResponse)a2[0]).toByteArray().getBytes(), StandardCharsets.UTF_8).replace("\r",""));
          return null; }); }
      if (m.getName().equals("swingUtils")) return proxy(burp.api.montoya.ui.swing.SwingUtils.class, (p3,m3,a3) -> m3.getName().equals("suiteFrame") ? suiteFrame : null);
      return null; });
    Object pers = proxy(Persistence.class, (p,m,a) -> m.getName().equals("preferences") ? pr : null);
    Object log = proxy(burp.api.montoya.logging.Logging.class, (p,m,a) -> null);
    Object http = proxy(burp.api.montoya.http.Http.class, (p,m,a) -> m.getName().equals("sendRequest") && sender != null ? sender.apply((HttpRequest) a[0]) : null);
    Object rep = proxy(burp.api.montoya.repeater.Repeater.class, (p,m,a) -> null);
    return proxy(MontoyaApi.class, (p,m,a) -> switch (m.getName()) { case "userInterface" -> ui; case "persistence" -> pers; case "logging" -> log; case "http" -> http; case "repeater" -> rep; default -> null; });
  }

  /** Servidor simulado (QA) para producir resultados realistas con el clasificador real. */
  static Resp sim(TestCase t, int i) {
    String body = t.request.bodyToString(); String path = t.request.path();
    List<HttpHeader> json = List.of(new Fake.H("Content-Type","application/json"));
    if (t.module.equals(Profile.M_HEADERS) && t.param.equalsIgnoreCase("Authorization") && (t.payload.startsWith("(") || t.payload.contains("invalido"))) return new Resp(401, json, "{\"error\":\"unauthorized\"}");
    if (t.module.equals(Profile.M_HEADERS) && t.param.equalsIgnoreCase("x-channel") && t.payload.equals("ATM")) return new Resp(200, json, "{\"saldo\":1520.30,\"cuenta\":\"2200123456\"}");
    if (t.module.equals(Profile.M_METHOD)) return t.payload.equals("OPTIONS") ? new Resp(200, json, "") : new Resp(405, json, "{\"error\":\"method not allowed\"}");
    if (t.module.equals(Profile.M_INJECTION) && t.payload.contains("{{1337*13}}") && t.param.equals("referencia")) return new Resp(200, json, "{\"ok\":true,\"referencia\":\"ABC17381\"}");
    if (t.module.equals(Profile.M_INJECTION) && t.note.equals("SQL") && t.param.equals("referencia") && i % 3 == 0) return new Resp(500, json, "{\"error\":\"ORA-01756: quoted string not properly terminated\"}");
    if (t.module.equals(Profile.M_BOUNDARY) && t.param.equals("monto") && t.payload.equals("-0.01")) return new Resp(200, json, "{\"ok\":true,\"id\":\"TRX-99\"}");
    if (t.module.equals(Profile.M_TRAVERSAL)) return new Resp(400, json, "{\"error\":\"ruta inválida\"}");
    if (t.module.equals(Profile.M_ENCODED_ID) && t.note.equals("Identidad")) return new Resp(200, json, "{\"item\":\"ok\"}");
    if (t.module.equals(Profile.M_ENCODED_ID) && t.note.equals("ID alterado") && i % 2 == 0) return new Resp(200, json, "{\"item\":\"otro\",\"precio\":12}");
    if (t.module.equals(Profile.M_HPP) && i % 5 == 0) return new Resp(200, json, "{\"ref\":\"appsec_hpp\"}");
    if (t.expect == TestCase.Expect.REJECT || i % 4 != 0) return new Resp(400, json, "{\"error\":\"validation failed\"}");
    return new Resp(200, json, "{\"ok\":true}");
  }

  static int id = 0;
  public static void run(MainTab tab, Profile p, String group, HttpRequest base, Profile.Mode mode, String env, Set<String> techs, Environment e) throws Exception {
    p.group = group;
    Transport tr = new Transport(e);
    Context c = new Context(base, p, mode, tr, techs); c.markers = Markers.extract(base, null);
    List<TestCase> cs = new ArrayList<>();
    InputMutators.generate(c, cs); Boundary.generate(c, cs); Injections.generate(c, cs); PathTraversal.generate(c, cs); ParamPollution.generate(c, cs);
    RequestMutators.generate(c, cs); EncodedIds.generate(c, cs); JweTests.generate(c, base, cs); HybridTests.generate(c, base, cs);
    String ep = base.method() + " " + base.httpService().host() + base.path().replaceAll("\\?.*", "");
    Classifier.Baseline bl = new Classifier.Baseline(200, 60, "{\"ok\":true}");
    tab.add(row(ep, base.httpService().host(), mode.label + " (auto)", env, new TestCase(Profile.M_BASELINE,"REQUEST","-","(original)",base,TestCase.Expect.ACCEPT,"Request original"),
        new Resp(200, List.of(new Fake.H("Content-Type","application/json")), "{\"ok\":true}"), Result.Verdict.BASE, "Respuesta de referencia", p));
    for (String t : techs) tab.add(row(ep, base.httpService().host(), mode.label+" (auto)", env, new TestCase(Profile.M_TECH,"RESPONSE","Tecnología",TechFingerprint.name(t),base,TestCase.Expect.PROBE,""), null, Result.Verdict.INFO, "Evidencia: cabeceras y error por defecto", p));
    for (WebChecks.Check ch : WebChecks.passive(Map.of("content-type", mode==Profile.Mode.WEB?"text/html":"application/json","server","nginx/1.25.3","x-frame-options","DENY"), true, mode, p.sessionCookie))
      tab.add(row(ep, base.httpService().host(), mode.label+" (auto)", env, new TestCase(Profile.M_WEB,"RESPONSE",ch.param(),ch.observed(),base,TestCase.Expect.PROBE,""), null, ch.verdict(), ch.reason(), p));
    int i = 0;
    for (TestCase t : cs) {
      Resp r = sim(t, i++);
      Map<String,String> hs = new HashMap<>(); for (HttpHeader h : r.hs) hs.put(h.name().toLowerCase(), h.value());
      Classifier.Verdicted v = Classifier.classify(t, new Classifier.Resp(r.code, r.txt.length(), r.txt, hs), bl, mode);
      Result res = row(ep, base.httpService().host(), mode.label+" (auto)", env, t, r, v.verdict(), v.reason(), p);
      if (e != null && t.wireOverride == null) { res.requestPlain = t.request.bodyToString(); res.responsePlain = r.txt; }
      tab.add(res);
    }
  }
  static Result row(String ep, String host, String mode, String env, TestCase t, Resp r, Result.Verdict v, String reason, Profile p) {
    Result x = new Result(); x.id = ++id; x.run = 1; x.endpoint = ep; x.host = host; x.mode = mode; x.environment = env; x.test = t;
    x.rr = new RR(t.wireOverride != null ? t.wireOverride : t.request, r == null ? new Resp(200, List.of(), "{\"ok\":true}") : r);
    x.status = r == null ? 200 : r.code; x.length = r == null ? 11 : r.txt.length(); x.timeMs = 40 + (id * 37) % 180; x.verdict = v; x.reason = reason;
    x.validation = p.validationFor(t.module); x.group = p.group; x.timestamp = System.currentTimeMillis(); return x;
  }

  static void layout(Component c) { c.doLayout(); if (c instanceof Container k) for (Component ch : k.getComponents()) layout(ch); }
  public static void shot(JComponent c, int w, int h, String name) throws Exception {
    SwingUtilities.invokeAndWait(() -> { c.setSize(w, h); for (int k = 0; k < 3; k++) layout(c); });
    BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
    SwingUtilities.invokeAndWait(() -> { Graphics2D g = img.createGraphics(); g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON); c.printAll(g); g.dispose(); });
    ImageIO.write(img, "png", new File(OUT + name)); System.out.println("ok " + name);
  }

  public static void main(String[] a) throws Exception {
    new File(OUT).mkdirs(); Fake.init();
    UIManager.setLookAndFeel("javax.swing.plaf.nimbus.NimbusLookAndFeel");
    MontoyaApi api = api();
    MainTab[] tabH = new MainTab[1];
    SwingUtilities.invokeAndWait(() -> tabH[0] = new MainTab(api));
    MainTab tab = tabH[0];
    Profile p = new Profile(); p.modules.addAll(List.of(Profile.M_CHARS, Profile.M_HEADERS, Profile.M_JSON_TYPES, Profile.M_BOUNDARY, Profile.M_INJECTION, Profile.M_TRAVERSAL,
        Profile.M_MASS, Profile.M_HPP, Profile.M_METHOD, Profile.M_ENCODED_ID, Profile.M_COOKIES, Profile.M_JWE));
    p.fieldRegex.put("monto", java.util.regex.Pattern.compile("^[0-9]{1,10}(\\.[0-9]{1,2})?$"));
    var pagos = Fake.req("api-qa.mibanco.test", true, "POST /api/v1/pagos HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nContent-Type: application/json\r\nAuthorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJh\r\nx-channel: APP\r\nx-guid: 6f1c2a7d-3b8e-4f6a-9c5d-7e9b1a3c5e7f\r\n\r\n{\"monto\":150.75,\"referencia\":\"ABC\",\"cuentaDestino\":\"2200987654\"}");
    run(tab, p, "HU-4821 Pagos a terceros", pagos, Profile.Mode.APIM, "QA APIM", Set.of("spring"), null);
    var saldo = Fake.req("api-qa.mibanco.test", true, "GET /api/v1/cuentas/2200123456/saldo HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nAuthorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJh\r\nx-channel: APP\r\n\r\n");
    Profile p2 = new Profile(); p2.modules.clear(); p2.modules.addAll(List.of(Profile.M_HEADERS, Profile.M_METHOD, Profile.M_PATH_ID, Profile.M_TRAVERSAL));
    run(tab, p2, "HU-4821 Pagos a terceros", saldo, Profile.Mode.APIM, "QA APIM", Set.of("spring"), null);
    var web = Fake.req("tienda-qa.mibanco.test", true, "GET /carrito/agregado?item=Z2lkOi8vdGllbmRhL0NhcnJpdG8vMTAwMjM HTTP/1.1\r\nHost: tienda-qa.mibanco.test\r\nAccept: text/html\r\nCookie: _session_id=8f3a1c9e2b7d4f60; tema=claro\r\n\r\n");
    Profile p3 = new Profile(); p3.modules.clear(); p3.modules.addAll(List.of(Profile.M_CHARS, Profile.M_COOKIES, Profile.M_ENCODED_ID, Profile.M_HPP, Profile.M_WEB));
    run(tab, p3, "TS-112 Portal web de comercios", web, Profile.Mode.WEB, "-", Set.of("rails","nginx"), null);
    Thread.sleep(1500);
    SwingUtilities.invokeAndWait(() -> {});
    // Pestañas
    JTabbedPane tabs = find(tab, JTabbedPane.class);
    SwingUtilities.invokeAndWait(() -> tabs.setSelectedIndex(0));
    Thread.sleep(1200);
    shot(tab, 2000, 760, "01-resumen.png");
    SwingUtilities.invokeAndWait(() -> tabs.setSelectedIndex(1));
    JTable table = find(tab, JTable.class);
    SwingUtilities.invokeAndWait(() -> { for (int r = 0; r < table.getRowCount(); r++) if (String.valueOf(table.getValueAt(r, 12)).contains("Falla")) { table.setRowSelectionInterval(r, r); break; } });
    Thread.sleep(300);
    shot(tab, 2000, 900, "02-resultados.png");
    JTabbedPane viewer = findAll(tab, JTabbedPane.class).get(1);
    SwingUtilities.invokeAndWait(() -> viewer.setSelectedIndex(3));
    shot(tab, 2000, 900, "03-resultados-detalle.png");
    SwingUtilities.invokeAndWait(() -> tabs.setSelectedIndex(2));
    Thread.sleep(900);
    JTree tree = find(tab, JTree.class);
    SwingUtilities.invokeAndWait(() -> { for (int r = 0; r < tree.getRowCount(); r++) tree.expandRow(r); tree.setSelectionRow(2); });
    shot(tab, 2000, 560, "04-tarjetas.png");
    // Filtro por tarjeta activa
    JComboBox<?> combo = find(tab, JComboBox.class);
    SwingUtilities.invokeAndWait(() -> { combo.setSelectedIndex(1); tabs.setSelectedIndex(0); });
    Thread.sleep(1200);
    shot(tab, 2000, 700, "05-resumen-tarjeta.png");
    // Imagen exportada del resumen
    ResultStore store = (ResultStore) field(tab, "store");
    ImageIO.write(SummaryPainter.render(SummaryPainter.Data.from(store.visible(), store::alias), "HU-4821 Pagos a terceros", 1.0), "png", new File(OUT + "06-resumen-exportado.png"));
    // Diálogo de configuración
    ConfigDialog.previewHook = panel -> { try { shot(wrap(panel), 860, panel.getPreferredSize().height + 20, "07-dialogo.png"); } catch (Exception ex) { throw new RuntimeException(ex); } return JOptionPane.CANCEL_OPTION; };
    Thread t = new Thread(() -> ConfigDialog.show(api, null, 1, store.groups(), "HU-4821 Pagos a terceros")); t.start(); t.join();
    // Menú contextual de Burp (ilustrativo) + submenú real de la extensión
    JPanel menuShot = new JPanel(null); menuShot.setBackground(new Color(0xF2F2F2));
    JPanel m1 = menuPanel(List.of(new JMenuItem("Send to Repeater"), new JMenuItem("Send to Intruder"), new JMenuItem("Send to Organizer"), new JSeparator(), arrow("Extensions")));
    JPanel m2 = menuPanel(List.of(arrow("AppSec Sweep"), new JMenuItem("Burp2Confluence")));
    JMenuItem run = new JMenuItem("Ejecutar validaciones (1 request)"); run.setArmed(true);
    JPanel m3 = menuPanel(List.of(run, new JMenuItem("Ver JWE en texto plano / recifrar a Repeater")));
    SwingUtilities.invokeAndWait(() -> {
      m1.setBounds(20, 20, m1.getPreferredSize().width + 20, m1.getPreferredSize().height);
      m2.setBounds(m1.getX() + m1.getWidth() - 4, m1.getY() + m1.getHeight() - 30, m2.getPreferredSize().width + 20, m2.getPreferredSize().height);
      m3.setBounds(m2.getX() + m2.getWidth() - 4, m2.getY(), m3.getPreferredSize().width + 10, m3.getPreferredSize().height);
      menuShot.add(m1); menuShot.add(m2); menuShot.add(m3);
    });
    shot(menuShot, 900, 190, "08-menu-burp.png");
    // Menú de la tabla de resultados (real)
    ToolActions ta = new ToolActions(api, tab, store);
    JPopupMenu rm = ta.menu(() -> List.of(), e -> {});
    List<Component> items = new ArrayList<>(List.of(rm.getComponents()));
    JPanel m4 = menuPanel(items);
    JPanel rmShot = new JPanel(null); rmShot.setBackground(new Color(0xF2F2F2));
    SwingUtilities.invokeAndWait(() -> { m4.setBounds(15, 15, m4.getPreferredSize().width + 20, m4.getPreferredSize().height); rmShot.add(m4); });
    shot(rmShot, m4.getPreferredSize().width + 50, m4.getPreferredSize().height + 30, "09-menu-resultados.png");
    System.exit(0);
  }
  static JMenuItem arrow(String t) { JMenuItem i = new JMenuItem(t + "   \u25B6"); i.setArmed(true); return i; }
  public static JPanel menuPanel(List<Component> items) {
    JPanel p = new JPanel(); p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS)); p.setBackground(Color.WHITE);
    p.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(new Color(0xA0A0A0)), BorderFactory.createEmptyBorder(3, 0, 3, 0)));
    for (Component c : items) { if (c instanceof JComponent j) { j.setAlignmentX(0f); j.setMaximumSize(new Dimension(Integer.MAX_VALUE, j.getPreferredSize().height)); } p.add(c); }
    return p;
  }
  static JComponent wrap(JComponent panel) { JPanel w = new JPanel(new BorderLayout()); w.setBorder(BorderFactory.createEmptyBorder(10,10,10,10));
    JLabel title = new JLabel("AppSec Sweep — configurar corrida"); title.setFont(title.getFont().deriveFont(Font.BOLD, 14f)); title.setBorder(BorderFactory.createEmptyBorder(0,0,8,0));
    w.add(title, BorderLayout.NORTH); w.add(panel, BorderLayout.CENTER); return w; }
  public static Object field(Object o, String f) throws Exception { Field x = o.getClass().getDeclaredField(f); x.setAccessible(true); return x.get(o); }
  public static <T> T find(Container c, Class<T> k) { List<T> l = findAll(c, k); return l.isEmpty() ? null : l.get(0); }
  public static <T> List<T> findAll(Container c, Class<T> k) { List<T> out = new ArrayList<>(); for (Component ch : c.getComponents()) { if (k.isInstance(ch)) out.add(k.cast(ch)); if (ch instanceof Container cc) out.addAll(findAll(cc, k)); } return out; }
}
