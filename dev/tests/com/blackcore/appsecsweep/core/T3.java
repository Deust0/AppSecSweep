package com.blackcore.appsecsweep.core;
import com.blackcore.appsecsweep.Fake;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.*;
import burp.api.montoya.http.message.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.persistence.PersistedObject;
import com.blackcore.appsecsweep.core.*;
import com.blackcore.appsecsweep.modules.*;
import com.blackcore.appsecsweep.util.*;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class T3 {
  static void p(Object o){ System.out.println(o); }
  // ---- Fakes ----
  record Resp(int code, List<HttpHeader> hs, String txt) implements HttpResponse {
    public short statusCode(){return (short)code;} public burp.api.montoya.core.ByteArray body(){return new Fake.B(txt.getBytes());}
    public String bodyToString(){return txt;} public burp.api.montoya.core.ByteArray toByteArray(){return new Fake.B(txt.getBytes());}
    public List<HttpHeader> headers(){return hs;} }
  record RR(HttpRequest request, HttpResponse response) implements HttpRequestResponse {
    public HttpRequestResponse withAnnotations(burp.api.montoya.core.Annotations a){return this;} }
  static class PO implements PersistedObject {
    Map<String,Object> m = new HashMap<>();
    public PersistedObject getChildObject(String k){return (PersistedObject)m.get("c:"+k);} public void setChildObject(String k, PersistedObject o){m.put("c:"+k,o);}
    public void deleteChildObject(String k){m.remove("c:"+k);} public String getString(String k){return (String)m.get("s:"+k);} public void setString(String k,String v){m.put("s:"+k,v);}
    public Integer getInteger(String k){return (Integer)m.get("i:"+k);} public void setInteger(String k,int v){m.put("i:"+k,v);}
    public Long getLong(String k){return (Long)m.get("l:"+k);} public void setLong(String k,long v){m.put("l:"+k,v);}
    public HttpRequestResponse getHttpRequestResponse(String k){return (HttpRequestResponse)m.get("r:"+k);} public void setHttpRequestResponse(String k,HttpRequestResponse v){m.put("r:"+k,v);}
    public Set<String> childObjectKeys(){ Set<String> s=new HashSet<>(); for(String k:m.keySet()) if(k.startsWith("c:")) s.add(k.substring(2)); return s; } }

  @SuppressWarnings("unchecked")
  static <T> T proxy(Class<T> c, InvocationHandler h){ return (T)Proxy.newProxyInstance(T3.class.getClassLoader(), new Class<?>[]{c}, h); }

  public static void main(String[] a) throws Exception {
    Fake.init();
    burp.api.montoya.testhooks.Hooks.persisted = PO::new;
    burp.api.montoya.testhooks.Hooks.reqOpts = () -> proxy(RequestOptions.class, (pr,m,ar) -> pr);
    Profile prof = new Profile(); prof.modules.addAll(Profile.MODULES.keySet()); prof.modules.remove(Profile.M_DISCOVERY);

    // ---- Path traversal ----
    var dl = Fake.req("app.qa.test", true, "GET /api/v1/documentos/descargar?file=reportes/estado_2026.pdf&id=55 HTTP/1.1\r\nHost: app.qa.test\r\n\r\n");
    Context c = new Context(dl, prof, Profile.Mode.MICRO, new Transport(null), Set.of()); c.markers = Markers.extract(dl, null);
    List<TestCase> l = new ArrayList<>(); PathTraversal.generate(c, l);
    p("Path traversal (param file + ruta): " + l.size());
    for (int i: new int[]{0,1,3,4,6, l.size()-14, l.size()-10, l.size()-6, l.size()-1}) p("   "+l.get(i).location+" | "+l.get(i).payload+" | "+l.get(i).request.path());
    var st = Fake.req("cdn.qa.test", true, "GET /static/img/logo.png HTTP/1.1\r\nHost: cdn.qa.test\r\n\r\n");
    Context cs = new Context(st, prof, Profile.Mode.WEB, new Transport(null), Set.of()); cs.markers = Markers.extract(st, null);
    List<TestCase> ls = new ArrayList<>(); PathTraversal.generate(cs, ls); p("Path traversal en ruta estática: " + ls.size() + " ej: " + ls.get(0).request.path() + " | " + ls.get(6).request.path());
    var mk = Fake.req("app.qa.test", true, "POST /api/plantillas HTTP/1.1\r\nHost: app.qa.test\r\nContent-Type: application/json\r\n\r\n{\"tpl\":\"§factura.html§\",\"x\":1}");
    Context cm = new Context(Markers.extract(mk,null).clean, prof, Profile.Mode.MICRO, new Transport(null), Set.of()); cm.markers = Markers.extract(mk, null);
    List<TestCase> lm = new ArrayList<>(); PathTraversal.generate(cm, lm); p("Path traversal en marcador JSON: " + lm.size() + " ej: " + lm.get(0).request.bodyToString());
    TestCase pt = l.get(0);
    p("   clasif. /etc/passwd leído -> " + Classifier.classify(pt, new Classifier.Resp(200, 900, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1", Map.of()), new Classifier.Baseline(200,5000,"%pdf"), Profile.Mode.MICRO));
    p("   clasif. 400 -> " + Classifier.classify(pt, new Classifier.Resp(400, 90, "{\"error\":\"ruta inválida\"}", Map.of()), new Classifier.Baseline(200,5000,"%pdf"), Profile.Mode.MICRO));

    // ---- Inyecciones y valores límite ----
    var js = Fake.req("api.qa.test", true, "POST /api/v1/pagos?redirect=/inicio HTTP/1.1\r\nHost: api.qa.test\r\nContent-Type: application/json\r\n\r\n{\"monto\":100.50,\"fecha\":\"2026-11-23\",\"correo\":\"ana@banco.test\",\"referencia\":\"ABC\",\"activo\":true}");
    Context cj = new Context(js, prof, Profile.Mode.MICRO, new Transport(null), Set.of()); cj.markers = Markers.extract(js, null);
    List<TestCase> li = new ArrayList<>(); Injections.generate(cj, li);
    Map<String,Integer> cat = new TreeMap<>(); for (TestCase t: li) cat.merge(t.note,1,Integer::sum); p("Inyecciones: " + li.size() + " " + cat);
    TestCase ssti = li.stream().filter(t->t.payload.contains("{{1337*13}}")).findFirst().get();
    p("   SSTI reflejado (no evaluado) -> " + Classifier.classify(ssti, new Classifier.Resp(400,40,"{\"error\":\"valor {{1337*13}} inválido\"}",Map.of()), new Classifier.Baseline(200,50,""), Profile.Mode.MICRO).verdict());
    p("   SSTI evaluado -> " + Classifier.classify(ssti, new Classifier.Resp(200,40,"{\"ref\":\"ABC17381\"}",Map.of()), new Classifier.Baseline(200,50,""), Profile.Mode.MICRO));
    TestCase redir = li.stream().filter(t->t.note.equals("Redirección abierta")).findFirst().get();
    p("   Redirección -> " + Classifier.classify(redir, new Classifier.Resp(302,0,"",Map.of("location","https://appsec-sweep.invalid/")), null, Profile.Mode.WEB));
    TestCase sql = li.stream().filter(t->t.note.equals("SQL")).findFirst().get();
    p("   SQL error -> " + Classifier.classify(sql, new Classifier.Resp(500,90,"ORA-01756: quoted string not properly terminated",Map.of()), new Classifier.Baseline(200,50,""), Profile.Mode.MICRO));
    List<TestCase> lb = new ArrayList<>(); Boundary.generate(cj, lb);
    Map<String,Integer> bc = new TreeMap<>(); for (TestCase t: lb) bc.merge(t.param,1,Integer::sum); p("Valores límite: " + lb.size() + " " + bc);
    TestCase neg = lb.stream().filter(t->t.param.equals("monto") && t.payload.equals("-1")).findFirst().get();
    p("   monto -1 -> " + neg.request.bodyToString() + " | aceptado: " + Classifier.classify(neg, new Classifier.Resp(200,50,"{}",Map.of()), new Classifier.Baseline(200,50,"{}"), Profile.Mode.MICRO));
    TestCase feb = lb.stream().filter(t->t.payload.equals("2026-02-30")).findFirst().get();
    p("   fecha 2026-02-30 aceptada -> " + Classifier.classify(feb, new Classifier.Resp(200,50,"{}",Map.of()), new Classifier.Baseline(200,50,"{}"), Profile.Mode.MICRO).verdict());

    // ---- Rate limit (servidor simulado) ----
    for (String mode : List.of("limita", "evadible", "sin-limite")) {
      final int[] count = {0};
      RateLimitProbe.Sender sender = req -> { synchronized(count){ count[0]++; }
        boolean spoof = req.headerValue("X-Forwarded-For") != null;
        int n; synchronized(count){ n = count[0]; }
        if (!mode.equals("sin-limite") && n > 12 && !(mode.equals("evadible") && spoof))
          return new RR(req, new Resp(429, List.of(new Fake.H("Retry-After","30"), new Fake.H("X-RateLimit-Remaining","0")), "too many"));
        return new RR(req, new Resp(200, List.of(new Fake.H("X-RateLimit-Remaining", String.valueOf(Math.max(0, 12-n)))), "{}")); };
      var get = Fake.req("api.qa.test", true, "GET /api/v1/saldo HTTP/1.1\r\nHost: api.qa.test\r\n\r\n");
      Profile rp = new Profile(); rp.rlRequests = 40; rp.rlConcurrency = 2;
      var probe = cons(RateLimitProbe.class, rp);
      var m = RateLimitProbe.class.getDeclaredMethod("run", HttpRequest.class, int.class, RateLimitProbe.class.getDeclaredClasses()[0].isInterface()? RateLimitProbe.class.getDeclaredClasses()[0] : findIface());
      m.setAccessible(true);
      List<?> fs = (List<?>) m.invoke(probe, get, 200, sender);
      p("Rate limit [" + mode + "] requests enviados=" + count[0]);
      for (Object f : fs) p("   " + f.toString().replaceAll("rr=[^,]*, ", "").replaceAll("Finding\\[", "").substring(0, Math.min(200, f.toString().length())));
    }
    Profile rp2 = new Profile(); var post = Fake.req("api.qa.test", true, "POST /api/v1/transferir HTTP/1.1\r\nHost: api.qa.test\r\n\r\n{}");
    var m2 = RateLimitProbe.class.getDeclaredMethod("run", HttpRequest.class, int.class, findIface()); m2.setAccessible(true);
    p("Rate limit POST sin autorización -> " + ((List<?>) m2.invoke(cons(RateLimitProbe.class, rp2), post, 200, null)).get(0).toString().replaceAll("rr=[^,]*, ",""));

    // ---- Smuggling (servidor simulado) ----
    for (String srv : List.of("seguro", "cl.te")) {
      List<String> sentRaw = Collections.synchronizedList(new ArrayList<>());
      Http http = proxy(Http.class, (pr, m, ar) -> {
        HttpRequest r = (HttpRequest) ar[0];
        String raw = new String(r.toByteArray().getBytes(), StandardCharsets.ISO_8859_1); sentRaw.add(raw);
        boolean te = raw.toLowerCase().contains("transfer-encoding") && raw.toLowerCase().contains("chunked");
        boolean clte = raw.contains("Content-Length: 4") && te;
        if (srv.equals("cl.te") && clte && raw.contains("Transfer-Encoding: chunked\r\n")) return new RR(r, null); // timeout simulado
        return new RR(r, new Resp(te ? 400 : 200, List.of(), "ok")); });
      MontoyaApi api = proxy(MontoyaApi.class, (pr, m, ar) -> m.getName().equals("http") ? http : null);
      var base = Fake.req("api.qa.test", true, "GET /api/v1/saldo HTTP/1.1\r\nHost: api.qa.test\r\nAuthorization: Bearer x\r\n\r\n");
      Constructor<SmugglingProbe> k = SmugglingProbe.class.getDeclaredConstructor(MontoyaApi.class, int.class, java.util.function.BooleanSupplier.class); k.setAccessible(true);
      SmugglingProbe sp = k.newInstance(api, 3000, (java.util.function.BooleanSupplier) () -> false);
      Method run = SmugglingProbe.class.getDeclaredMethod("run", HttpRequest.class); run.setAccessible(true);
      List<?> fs = (List<?>) run.invoke(sp, base);
      Map<String,Integer> vc = new TreeMap<>(); for (Object f: fs) { String s = f.toString(); String v = s.replaceAll(".*verdict=([^,]+),.*","$1"); vc.merge(v,1,Integer::sum); }
      p("Smuggling [" + srv + "] requests=" + sentRaw.size() + " resultados=" + vc);
      for (Object f: fs) { String x = f.toString().replaceAll(", rr=.*", ""); if (!x.contains("Control OK")) p("   " + x); }
      if (srv.equals("seguro")) p("   ejemplo CL.TE enviado:\n" + sentRaw.get(1).replace("\r\n","⏎\n").lines().map(x->"      "+x).reduce((x,y)->x+"\n"+y).get());
    }

    // ---- Seguridad: Redactor, profundidad JSON, ${env:} ----
    String req = "POST /login?token=abc123def456&x=1 HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\r\nCookie: SESSION=s3cr3tv4lue; theme=dark\r\nx-api-key: QAKEY-1234567890\r\nContent-Type: application/json\r\n\r\n{\"usuario\":\"ana\",\"password\":\"Sup3rS3creta\",\"pin\":\"1234\",\"monto\":10}";
    p("Redactor:\n" + Redactor.redactMessage(req).lines().map(x->"      "+x).reduce((x,y)->x+"\n"+y).get());
    try { Json.parse("[".repeat(100000) + "]".repeat(100000)); p("Profundidad: NO limitada"); } catch (IllegalArgumentException e) { p("Profundidad JSON limitada: " + e.getMessage()); }
    try { Json.parse("{\"a\":"); } catch (IllegalArgumentException e) { p("JSON incompleto: " + e.getMessage()); }
    var tmp = java.nio.file.Files.createTempDirectory("asw"); java.nio.file.Files.writeString(tmp.resolve("clave.txt"), "SECRETO-DESDE-ARCHIVO\n");
    java.nio.file.Files.writeString(tmp.resolve("perfil.json"), "{\"ambientes\":[{\"nombre\":\"QA\",\"hosts\":[\"x\"],\"cabeceras\":{\"x-api-key\":\"${file:clave.txt}\",\"x-home\":\"${env:HOME}\"}}],\"tarjeta\":\"HU-9\"}");
    Profile pe = new Profile(); pe.loadFile(tmp.resolve("perfil.json")); p("Secretos resueltos: " + pe.environments.get(0).headers.keySet() + " file=" + pe.environments.get(0).headers.get("x-api-key").length() + " chars, env=" + (pe.environments.get(0).headers.get("x-home") != null) + ", tarjeta=" + pe.group);
    java.nio.file.Files.writeString(tmp.resolve("p2.json"), "{\"ambientes\":[{\"nombre\":\"QA\",\"cabeceras\":{\"k\":\"${env:NO_EXISTE_ASW}\"}}]}");
    try { new Profile().loadFile(tmp.resolve("p2.json")); } catch (Exception e) { p("Variable faltante: " + e.getMessage()); }

    // ---- Historial persistente ----
    PO root = new PO();
    burp.api.montoya.persistence.Persistence pers = proxy(burp.api.montoya.persistence.Persistence.class, (pr,m,ar) -> m.getName().equals("extensionData") ? root : null);
    MontoyaApi api2 = proxy(MontoyaApi.class, (pr,m,ar) -> m.getName().equals("persistence") ? pers : m.getName().equals("logging") ? proxy(burp.api.montoya.logging.Logging.class,(a1,b1,c1)->null) : null);
    Class<?> hc = Class.forName("com.blackcore.appsecsweep.ui.History");
    Constructor<?> hk = hc.getDeclaredConstructor(MontoyaApi.class); hk.setAccessible(true); Object h = hk.newInstance(api2);
    Method save = hc.getDeclaredMethod("save", Result.class); save.setAccessible(true);
    Method upd = hc.getDeclaredMethod("updateGroup", Collection.class); upd.setAccessible(true);
    Method meta = hc.getDeclaredMethod("saveMeta", List.class, Map.class, List.class); meta.setAccessible(true);
    Method load = hc.getDeclaredMethod("load"); load.setAccessible(true);
    Method clear = hc.getDeclaredMethod("clearAll"); clear.setAccessible(true);
    List<Result> rs = new ArrayList<>();
    for (int i=1;i<=3;i++){ Result r = new Result(); r.id=i; r.run=1; r.endpoint="GET api/v1/x"+i; r.host="api"; r.mode="Micro"; r.environment="-";
      r.test=new TestCase(Profile.M_CHARS,"JSON","monto","100'",dl,TestCase.Expect.PROBE,"n"); r.verdict=Result.Verdict.FALLA; r.reason="r"; r.validation="v"; r.group="HU-1";
      r.rr = new RR(dl, new Resp(200, List.of(), "{}")); r.status=200; save.invoke(h, r); rs.add(r); }
    rs.get(2).group = "TS-77 Tarjeta de seguridad"; upd.invoke(h, List.of(rs.get(2)));
    meta.invoke(h, List.of("HU-1","TS-77 Tarjeta de seguridad"), Map.of("GET api/v1/x1","Consulta de saldo"), List.of());
    Thread.sleep(500);
    Object loaded = load.invoke(h);
    List<Result> lr = res(loaded);
    p("Historial: " + lr.size() + " resultados | " + loaded.toString().replaceAll(".*(groups=.*)", "$1"));
    p("   grupos por resultado: " + lr.stream().map(r->r.id+"→"+r.group).toList() + " | rr conservado: " + (lr.get(0).rr != null));
    clear.invoke(h); Thread.sleep(300);
    p("   tras borrar historial: " + res(load.invoke(h)).size() + " resultados, claves de la extensión en el proyecto=" + root.m.keySet());
    System.exit(0);
  }
  static List<Result> res(Object loaded) throws Exception { Method m = loaded.getClass().getDeclaredMethod("results"); m.setAccessible(true); return (List<Result>) m.invoke(loaded); }
  static Class<?> findIface() { for (Class<?> c : RateLimitProbe.class.getDeclaredClasses()) if (c.isInterface()) return c; return null; }
  static <T> T cons(Class<T> c, Profile p) throws Exception { Constructor<T> k = c.getDeclaredConstructor(MontoyaApi.class, Profile.class, java.util.function.BooleanSupplier.class); k.setAccessible(true); return k.newInstance(null, p, (java.util.function.BooleanSupplier)() -> false); }
}
