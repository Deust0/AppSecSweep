package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.core.*;
import com.blackcore.appsecsweep.crypto.*;
import com.blackcore.appsecsweep.modules.*;
import com.blackcore.appsecsweep.util.Json;
import java.lang.reflect.*;
import java.nio.file.*;
import java.util.*;

public class T4 {
  static void p(Object o){ System.out.println(o); }
  @SuppressWarnings("unchecked") static <T> T proxy(Class<T> c, InvocationHandler h){ return (T)Proxy.newProxyInstance(T4.class.getClassLoader(), new Class<?>[]{c}, h); }

  static Environment env(String placement, String carrier, String cipher, String wrap, String enc, boolean encIv, String resp) throws Exception {
    Map<String,Object> h = new LinkedHashMap<>();
    h.put("algoritmo", cipher); h.put("bytesIv", cipher.contains("GCM") ? "12" : "16"); h.put("envolturaLlave", wrap); h.put("codificacion", enc);
    h.put("cifrarIv", encIv); h.put("ubicacionLlaveIv", carrier); h.put("ubicacionCifrado", placement); h.put("campo", placement.equals("BODY_JSON_FIELD") ? "payload.data" : "data");
    h.put("respuesta", resp); h.put("llavePublicaServidor", "/tmp/keys/gk-pub.pem"); h.put("llavePrivadaCliente", "/tmp/keys/cli-pkcs8.pem"); h.put("llavePrivadaServidor", "/tmp/keys/gk-pkcs8.pem");
    Map<String,Object> m = new LinkedHashMap<>(); m.put("nombre", "QA híbrido"); m.put("hosts", List.of("gk-qa.mibanco.test")); m.put("hibrido", h);
    m.put("cabeceras", Map.of("x-api-key", "QA-123"));
    return Environment.fromMap(m);
  }

  public static void main(String[] a) throws Exception {
    Fake.init();
    String plain = "{\"cuenta\":\"2200123456\",\"monto\":150.75,\"ñ\":\"á\"}";
    // ---- 1) Variantes de cifrado: ida y vuelta + archivo para verificación en Python ----
    List<Object> cases = new ArrayList<>(); int ok = 0, total = 0;
    for (String cipher : List.of("AES/GCM/NoPadding", "AES/CBC/PKCS5Padding", "AES/CTR/NoPadding"))
      for (String wrap : List.of("RSA-OAEP-256", "RSA-OAEP", "RSA1_5"))
        for (String enc : List.of("BASE64", "BASE64URL", "HEX"))
          for (boolean encIv : List.of(false, true)) {
            Environment e = env("BODY_RAW", "HEADER", cipher, wrap, enc, encIv, "SAME_KEY");
            Hybrid.Sealed s = Hybrid.seal(plain, e.hybrid); total++;
            Hybrid.Session r = Hybrid.recover(s.encKey(), s.encIv(), e.hybrid, e.hybrid.capturePrivateKey);
            if (Hybrid.open(s.ciphertext(), e.hybrid, r).equals(plain)) ok++;
            Map<String,Object> c = new LinkedHashMap<>(); c.put("cipher", cipher); c.put("wrap", wrap); c.put("enc", enc); c.put("encIv", encIv);
            c.put("k", s.encKey()); c.put("iv", s.encIv()); c.put("ct", s.ciphertext());
            c.put("rawKey", Hybrid.encode(s.session().key(), Hybrid.Encoding.BASE64)); c.put("rawIv", Hybrid.encode(s.session().iv(), Hybrid.Encoding.BASE64));
            cases.add(c);
          }
    Files.writeString(Path.of("/tmp/keys/hybrid-cases.json"), Json.write(cases));
    p("Híbrido ida y vuelta: " + ok + "/" + total + " combinaciones (3 cifrados × 3 envolturas × 3 codificaciones × IV en claro/cifrado)");
    p("Self-test pestaña Cifrado:\n" + Hybrid.selfTest(env("BODY_RAW","HEADER","AES/GCM/NoPadding","RSA-OAEP-256","BASE64",false,"SAME_KEY").hybrid).trim());

    // ---- 2) Ubicaciones + request capturado + respuesta ----
    for (String[] v : new String[][]{{"BODY_RAW","HEADER"},{"BODY_JSON_FIELD","HEADER"},{"QUERY_PARAM","QUERY"},{"FORM_PARAM","HEADER"}}) {
      Environment e = env(v[0], v[1], "AES/GCM/NoPadding", "RSA-OAEP-256", "BASE64", false, "SAME_KEY");
      Transport tr = new Transport(e);
      var logical = Fake.req("gk-qa.mibanco.test", true, "POST /gk/api/v1/pagos?canal=APP HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\nContent-Type: application/json\r\nAuthorization: Bearer x\r\n\r\n" + plain);
      Transport.Wire w = tr.seal(logical);
      String wireTxt = new String(w.request().toByteArray().getBytes(), java.nio.charset.StandardCharsets.ISO_8859_1).replace("\r","");
      String server = serverDecrypt(w.request(), e.hybrid);
      // El gatekeeper responde cifrado con la misma llave/IV
      Hybrid.Sealed back = Hybrid.seal("{\"codigo\":\"00\",\"saldo\":15.2}".getBytes(), e.hybrid, w.session(), e.hybrid.serverPublicKey);
      String respPlain = tr.plainResponse("{\"data\":\"" + back.ciphertext() + "\",\"ts\":1}", Map.of(), w.session());
      // Request capturado (como llega desde Proxy) → texto plano → request lógico
      Transport tr2 = new Transport(e);
      String recovered = tr2.unwrap(w.request());
      var logical2 = tr2.logicalFrom(w.request(), recovered);
      p("[" + v[0] + " / " + v[1] + "] servidor descifró: " + plain.equals(server) + " | respuesta descifrada: " + respPlain
        + " | captura → texto plano: " + plain.equals(recovered) + " | lógico sin x-key: " + (logical2.headerValue("x-key") == null && !logical2.path().contains("x-key=") && !logical2.path().contains("data="))
        + " | x-api-key del ambiente: " + "QA-123".equals(w.request().headerValue("x-api-key")));
      p("     cable: " + wireTxt.lines().filter(l -> l.startsWith("POST") || l.toLowerCase().startsWith("x-") || l.startsWith("{") || l.startsWith("data=")).map(l -> l.length() > 110 ? l.substring(0,110) + "…" : l).reduce((x,y) -> x + " ⏎ " + y).orElse(""));
    }
    // Modo RESPONSE_HEADERS: el servidor manda su propia x-key (cifrada con la llave pública del cliente)
    Environment er = env("BODY_RAW","HEADER","AES/CBC/PKCS5Padding","RSA-OAEP-256","BASE64",false,"RESPONSE_HEADERS");
    Hybrid.Config cliCfg = er.hybrid.copy(); cliCfg.serverPublicKey = Pem.publicKey("/tmp/keys/cli-pub.pem");
    Hybrid.Sealed srv = Hybrid.seal("{\"ok\":true,\"modo\":\"cabeceras\"}", cliCfg);
    p("Respuesta con x-key/x-iv propias: " + new Transport(er).plainResponse(srv.ciphertext(), Map.of("x-key", srv.encKey(), "x-iv", srv.encIv()), null));

    // ---- 3) Pruebas del gatekeeper híbrido contra un gatekeeper simulado ----
    Environment e = env("BODY_JSON_FIELD","HEADER","AES/GCM/NoPadding","RSA-OAEP-256","BASE64",false,"SAME_KEY");
    Transport tr = new Transport(e);
    var logical = Fake.req("gk-qa.mibanco.test", true, "POST /gk/api/v1/pagos HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\nContent-Type: application/json\r\n\r\n" + plain);
    Profile prof = new Profile(); prof.modules.add(Profile.M_JWE);
    Context c = new Context(logical, prof, Profile.Mode.APIM, tr, Set.of());
    List<TestCase> ts = new ArrayList<>(); HybridTests.generate(c, tr.seal(logical).request(), ts);
    int rejected = 0;
    for (TestCase t : ts) {
      String r; try { r = serverDecrypt(t.wireOverride, e.hybrid); } catch (Exception ex) { r = null; }
      boolean accepted = plain.equals(r);
      if (!accepted) rejected++;
      p(String.format("   %-62s esperado=%-6s gatekeeper estricto %s", t.payload, t.expect, accepted ? "ACEPTA" : "rechaza"));
    }
    p("Pruebas del gatekeeper: " + ts.size() + " generadas; un gatekeeper estricto rechaza " + rejected + " (el replay se acepta: es lo que se mide)");
  }

  /** Gatekeeper simulado: lee x-key/x-iv y el cifrado según la configuración y descifra con su llave privada. */
  static String serverDecrypt(HttpRequest r, Hybrid.Config c) throws Exception {
    String k = c.carrier == Hybrid.Carrier.HEADER ? r.headerValue(c.keyName) : q(r.path(), c.keyName);
    String iv = c.carrier == Hybrid.Carrier.HEADER ? r.headerValue(c.ivName) : q(r.path(), c.ivName);
    String ct = switch (c.placement) {
      case BODY_RAW -> r.bodyToString();
      case BODY_JSON_FIELD -> (String) Json.get(Json.parse(r.bodyToString()), new ArrayList<>(Arrays.asList((Object[]) c.field.split("\\."))));
      case QUERY_PARAM -> q(r.path(), c.field);
      case FORM_PARAM -> q("?" + r.bodyToString(), c.field);
    };
    if (k == null || iv == null || ct == null) throw new IllegalStateException("faltan valores");
    return Hybrid.open(ct, c, Hybrid.recover(k, iv, c, c.capturePrivateKey));
  }
  static String q(String path, String n) { int i = path.indexOf('?'); if (i < 0) return null;
    for (String kv : path.substring(i+1).split("&")) { String[] x = kv.split("=",2); if (java.net.URLDecoder.decode(x[0], java.nio.charset.StandardCharsets.UTF_8).equals(n)) return x.length>1 ? java.net.URLDecoder.decode(x[1], java.nio.charset.StandardCharsets.UTF_8) : ""; } return null; }
}
