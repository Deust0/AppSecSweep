package com.blackcore.appsecsweep;
import com.blackcore.appsecsweep.core.*;
import com.blackcore.appsecsweep.crypto.*;
import com.blackcore.appsecsweep.modules.*;
import com.blackcore.appsecsweep.util.Json;
import java.nio.file.*;
import java.util.*;

public class T2 {
  static void p(Object o){ System.out.println(o); }
  public static void main(String[] a) throws Exception {
    Fake.init();
    String K="/tmp/keys/";
    // ---- A) JWE ----
    var priv1 = Pem.privateKey(K+"gk-pkcs1.pem"); var priv8 = Pem.privateKey(K+"gk-pkcs8.pem");
    var pub = Pem.publicKey(K+"gk-pub.pem"); var pub1 = Pem.publicKey(K+"gk-pub-pkcs1.pem"); var pubc = Pem.publicKey(K+"gk-cert.pem");
    p("PEM equal: "+pub.equals(pub1)+" "+pub.equals(pubc)+" "+java.util.Arrays.equals(priv1.getEncoded(),priv8.getEncoded()));
    int ok=0, tot=0;
    for (String alg: List.of("RSA-OAEP-256","RSA-OAEP","RSA1_5")) for (String enc: List.of("A128GCM","A192GCM","A256GCM","A128CBC-HS256","A192CBC-HS384","A256CBC-HS512")) {
      Jwe.Params pr=new Jwe.Params(); pr.alg=alg; pr.enc=enc; pr.publicKey=pub1; pr.privateKey=priv1; pr.kid="qa-2026";
      String c=Jwe.encrypt("{\"cuenta\":\"220\",\"monto\":10.5,\"ñ\":\"á\"}", pr); tot++;
      if (Jwe.decrypt(c, pr).equals("{\"cuenta\":\"220\",\"monto\":10.5,\"ñ\":\"á\"}")) ok++;
      if (alg.equals("RSA-OAEP-256") && enc.equals("A256GCM")) Files.writeString(Path.of("/tmp/keys/java1.jwe"), c);
      if (alg.equals("RSA-OAEP") && enc.equals("A128CBC-HS256")) Files.writeString(Path.of("/tmp/keys/java2.jwe"), c);
    }
    Jwe.Params d=new Jwe.Params(); d.alg="dir"; d.enc="A256GCM"; d.sharedSecret=new byte[32];
    tot++; if (Jwe.decrypt(Jwe.encrypt("hola",d),d).equals("hola")) ok++;
    p("JWE roundtrip "+ok+"/"+tot);
    if (Files.exists(Path.of("/tmp/keys/py.jwe"))) { Jwe.Params pr=new Jwe.Params(); pr.privateKey=priv8; p("Python->Java: "+Jwe.decrypt(Files.readString(Path.of("/tmp/keys/py.jwe")), pr)); }

    // ---- B) ID codificado (valor de referencia, solo texto) ----
    String ref="Z2lkOi8vbGVhbnB1Yi9TdG9yZTo6Q2FydEl0ZW0vNzY5NTM5OQ";
    var dec = EncodedIds.detect(ref);
    p("Detect: "+dec.label()+" -> "+dec.text()+" | re-encode identical: "+dec.encode(dec.text()).equals(ref));
    for (String[] v: EncodedIds.variants(dec.text())) p("   "+v[2]+": "+v[1]+" => "+dec.encode(v[0]));

    // ---- C) Web GET (host ficticio) ----
    Profile prof = new Profile(); prof.modules.addAll(Profile.MODULES.keySet()); prof.modules.remove(Profile.M_DISCOVERY);
    var web = Fake.req("shop.example.test", true, "GET /shopping_cart/added?item="+ref+" HTTP/1.1\r\nHost: shop.example.test\r\nAccept: text/html\r\nCookie: _session_id=abcdef123456; theme=dark\r\n\r\n");
    p("Modo detectado web: "+ detect(web));
    Context c = new Context(web, prof, Profile.Mode.WEB, new Transport(null), Set.of("rails"));
    c.markers = Markers.extract(web, null);
    List<TestCase> cs = gen(c, web);
    summary("WEB GET", cs);
    for (TestCase t: cs) if (t.module.equals(Profile.M_ENCODED_ID)) p("   ENC "+t.param+" | "+t.payload+" | "+t.request.path());
    for (TestCase t: cs) if (t.module.equals(Profile.M_HPP)) p("   HPP "+t.payload+" | "+t.request.path());
    for (TestCase t: cs) if (t.module.equals(Profile.M_MASS)) { p("   MASS "+t.request.path()); break; }
    for (TestCase t: cs) if (t.module.equals(Profile.M_COOKIES)) p("   COOKIE "+t.param+" "+t.payload+" "+t.expect+" | "+t.request.headerValue("Cookie"));

    // ---- D) JWE en JSON anidado ----
    Environment env = new Environment(); env.name="QA gatekeeper"; env.jwe=new Jwe.Params(); env.jwe.publicKey=pub; env.jwe.privateKey=priv8; env.jwe.kid="qa-2026";
    env.format=Environment.JweFormat.JSON; env.jsonField="payload.data"; env.headers.put("x-api-key","QA-KEY");
    String plain="{\"cliente\":{\"identificacion\":\"1712345678\"},\"monto\":100.50,\"tipo\":\"AHO\"}";
    String wireBody="{\"payload\":{\"data\":\""+Jwe.encrypt(plain, env.jwe)+"\"},\"meta\":{\"version\":1}}";
    var jreq = Fake.req("gk-qa.banco.test", true, "POST /gk/api/v1/transferencias HTTP/1.1\r\nHost: gk-qa.banco.test\r\nContent-Type: application/json\r\nAuthorization: Bearer AAA\r\nx-channel: APP\r\nx-guid: 11111111-2222-3333-4444-555555555555\r\nContent-Length: "+wireBody.length()+"\r\n\r\n"+wireBody);
    Transport tr = new Transport(env);
    String un = tr.unwrapRequestBody(jreq.bodyToString());
    p("Unwrap JSON anidado OK: "+plain.equals(un));
    var logical = jreq.withBody(un);
    var wire = tr.toWire(logical.withBody(plain.replace("100.50","1")));
    p("Wire body: "+wire.bodyToString().substring(0,60)+"…  x-api-key="+wire.headerValue("x-api-key"));
    Object w = Json.parse(wire.bodyToString());
    p("Envoltorio conservado (meta): "+Json.write(Json.get(w, List.of("meta")))+" | descifra: "+Jwe.decrypt((String)Json.get(w,List.of("payload","data")), env.jwe));
    String respBody="{\"codigo\":\"00\",\"resp\":{\"x\":\""+Jwe.encrypt("{\"saldo\":15.20}", env.jwe)+"\"}}";
    p("Response descifrada: "+tr.plainResponse(respBody));
    Context cj = new Context(logical, prof, Profile.Mode.APIM, tr, Set.of("spring"));
    cj.markers = Markers.extract(logical, null);
    List<TestCase> cjs = gen(cj, jreq); summary("JWE JSON POST", cjs);
    for (TestCase t: cjs) if (t.module.equals(Profile.M_JWE)) p("   JWE "+t.payload+" ["+t.expect+"]");
    // verificar que el ciphertext alterado no descifra y el bueno sí
    int dec_ok=0; for (TestCase t: cjs) if (t.module.equals(Profile.M_JWE) && t.payload.contains("alterado")) { try { Object o=Json.parse(t.wireOverride.bodyToString()); Jwe.decrypt((String)Json.get(o,List.of("payload","data")), env.jwe);} catch(Exception e){ dec_ok++; } }
    p("   JWE alterados que fallan al descifrar: "+dec_ok);

    // ---- E) Marcadores ----
    var mk = Fake.req("api.qa.test", true, "POST /api/v1/clientes?id=§55§&x=1 HTTP/1.1\r\nHost: api.qa.test\r\nContent-Type: application/json\r\nx-channel: §APP§\r\nContent-Length: 10\r\n\r\n{\"identificacion\":\"§1712345678§\",\"monto\":§100.50§,\"nombre\":\"Ana\"}");
    Markers m = Markers.extract(mk, null);
    for (Markers.Point pt: m.points) p("   punto "+pt.label());
    p("   limpio: "+m.clean.path()+" | "+m.clean.bodyToString()+" | CL="+m.clean.headerValue("Content-Length"));
    Context cm = new Context(m.clean, prof, Profile.Mode.MICRO, new Transport(null), Set.of()); cm.markers=m;
    List<TestCase> cms = gen(cm, mk); summary("MARCADORES", cms);
    for (TestCase t: cms) if (t.location.equals("MARCADOR") && (t.payload.endsWith("'")||t.payload.equals("null"))) p("   "+t.param+" "+t.payload+" -> "+(t.param.contains("URL")?t.request.path():t.param.contains("cabecera")?t.request.headerValue("x-channel"):t.request.bodyToString())+" CL="+t.request.headerValue("Content-Length"));
    // selección en lugar de marcadores
    var sel = Fake.req("api.qa.test", true, "GET /api/v1/cuentas?num=220099 HTTP/1.1\r\nHost: api.qa.test\r\n\r\n");
    String raw = new String(sel.toByteArray().getBytes(), java.nio.charset.StandardCharsets.ISO_8859_1);
    int st = raw.indexOf("220099");
    Markers ms = Markers.extract(sel, new int[]{st, st+6}); p("   selección: "+ms.points.get(0).label());

    // ---- F) Form POST HPP ----
    var form = Fake.req("web.qa.test", true, "POST /login HTTP/1.1\r\nHost: web.qa.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\nuser=ana&monto=10");
    Context cf = new Context(form, prof, Profile.Mode.WEB, new Transport(null), Set.of()); cf.markers=Markers.extract(form,null);
    List<TestCase> cfs = gen(cf, form); summary("FORM POST", cfs);
    for (TestCase t: cfs) if (t.module.equals(Profile.M_HPP)||t.module.equals(Profile.M_MASS)) { p("   "+t.module+" "+t.request.bodyToString()); }

    // ---- G) Tecnología y descubrimiento ----
    Map<String,String> techs=new LinkedHashMap<>();
    TechFingerprint.detect(Map.of("server","nginx/1.25.3","set-cookie","JSESSIONID=1; Path=/"), "{\"timestamp\":\"x\",\"status\":404,\"error\":\"Not Found\",\"path\":\"/x\"}", techs);
    p("Tech: "+techs);
    p("Prefijos: "+Discovery.prefixes("/ms-clientes/api/v1/clientes/123?x=1", 2)+" listas="+Discovery.listsFor(techs.keySet()));
    Map<String,Classifier.Baseline> s404 = new LinkedHashMap<>(); s404.put("/", new Classifier.Baseline(404,120,"")); s404.put("/ms-clientes/", new Classifier.Baseline(200,900,"<html>spa</html>"));
    var mic = Fake.req("ms.qa.test", false, "GET /ms-clientes/api/v1/clientes/123 HTTP/1.1\r\nHost: ms.qa.test\r\n\r\n");
    Context cd = new Context(mic, prof, Profile.Mode.MICRO, new Transport(null), techs.keySet());
    prof.modules.add(Profile.M_DISCOVERY); List<TestCase> ds=new ArrayList<>(); Discovery.generate(cd, s404, ds); p("Descubrimiento: "+ds.size()+" pruebas, ej: "+ds.get(25).request.path()+" -> "+ds.get(25).endpointOverride);

    // ---- H) Clasificador ----
    TestCase act = ds.stream().filter(t->t.payload.equals("actuator/env")).findFirst().get();
    p("actuator/env 200 json -> "+Classifier.classify(act, new Classifier.Resp(200,500,"{\"activeProfiles\":[\"qa\"],\"propertySources\":[]}",Map.of()), null, Profile.Mode.MICRO));
    TestCase actp = ds.stream().filter(t->t.payload.equals("actuator/env") && t.param.equals("/ms-clientes/")).findFirst().get();
    p("actuator/env soft404 SPA -> "+Classifier.classify(actp, new Classifier.Resp(200,905,"<html>spa</html>",Map.of()), null, Profile.Mode.MICRO));
    TestCase cors = cs.stream().filter(t->t.location.equals("CORS")).findFirst().get();
    p("CORS reflejado+cred -> "+Classifier.classify(cors, new Classifier.Resp(200,10,"",Map.of("access-control-allow-origin",cors.payload,"access-control-allow-credentials","true")), null, Profile.Mode.WEB));
    TestCase ck = cs.stream().filter(t->t.module.equals(Profile.M_COOKIES)&&t.param.equals("_session_id")).findFirst().get();
    p("Sin cookie sesión → 302 login -> "+Classifier.classify(ck, new Classifier.Resp(302,0,"",Map.of("location","/users/sign_in")), new Classifier.Baseline(200,5000,""), Profile.Mode.WEB));
    TestCase hpp = cs.stream().filter(t->t.module.equals(Profile.M_HPP)).findFirst().get();
    p("HPP reflejado -> "+Classifier.classify(hpp, new Classifier.Resp(200,5000,"<p>appsec_hpp</p>",Map.of()), new Classifier.Baseline(200,5000,""), Profile.Mode.WEB));
    TestCase jt = cjs.stream().filter(t->t.module.equals(Profile.M_JWE)).findFirst().get();
    p("JWE texto plano aceptado -> "+Classifier.classify(jt, new Classifier.Resp(200,30,"{\"codigo\":\"00\"}",Map.of()), new Classifier.Baseline(200,30,""), Profile.Mode.APIM));
    var pas = WebChecks.passive(Map.of("content-type","text/html","set-cookie","_session_id=x; path=/; HttpOnly","server","nginx/1.25.3","x-frame-options","DENY"), true, Profile.Mode.WEB, prof.sessionCookie);
    for (var ch: pas) p("   pasivo "+ch.param()+" | "+ch.verdict()+" | "+ch.reason());
  }
  static Profile.Mode detect(burp.api.montoya.http.message.requests.HttpRequest r) throws Exception {
    var m = Engine.class.getDeclaredMethod("detectMode", burp.api.montoya.http.message.requests.HttpRequest.class, Map.class, Set.class); m.setAccessible(true);
    return (Profile.Mode)m.invoke(null, r, Map.of("content-type","text/html; charset=utf-8"), Set.of()); }
  static List<TestCase> gen(Context c, burp.api.montoya.http.message.requests.HttpRequest captured){
    List<TestCase> l=new ArrayList<>(); InputMutators.generate(c,l); ParamPollution.generate(c,l); RequestMutators.generate(c,l); EncodedIds.generate(c,l); WebChecks.cors(c,l); JweTests.generate(c,captured,l); return l; }
  static void summary(String n, List<TestCase> l){ Map<String,Integer> m=new TreeMap<>(); for(TestCase t:l) m.merge(Profile.shortName(t.module),1,Integer::sum); p(n+": "+l.size()+" "+m); }
}
