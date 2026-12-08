package com.blackcore.appsecsweep.core;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.crypto.*;
import com.blackcore.appsecsweep.modules.Context;
import com.blackcore.appsecsweep.modules.HybridTests;
import com.blackcore.appsecsweep.util.Json;

import java.util.*;

/** x-key / x-iv del request capturado (línea base) vs aleatorios por request. */
public class T8 {
  static void p(Object o) { System.out.println(o); }

  static Environment env(String sesion, boolean priv, String placement) throws Exception {
    Map<String, Object> h = new LinkedHashMap<>();
    h.put("contenido", "JWE_DIR"); h.put("codificacion", "BASE64URL"); h.put("ubicacionCifrado", placement); h.put("campo", "data");
    h.put("sesion", sesion); h.put("llavePublicaServidor", "/tmp/keys/gk-pub.pem");
    if (priv) h.put("llavePrivadaServidor", "/tmp/keys/gk-pkcs8.pem");
    Map<String, Object> m = new LinkedHashMap<>(); m.put("nombre", "QA GK"); m.put("hosts", List.of("gk-qa.mibanco.test")); m.put("hibrido", h);
    return Environment.fromMap(m);
  }

  /** Gatekeeper: descifra data con la llave de x-key (privada del gatekeeper). */
  static String server(HttpRequest r, Hybrid.Config c) throws Exception {
    Hybrid.Session s = Hybrid.recover(r.headerValue(c.keyName), r.headerValue(c.ivName), c, Pem.privateKey("/tmp/keys/gk-pkcs8.pem"));
    String jwe = (String) ((Map<?, ?>) Json.parse(r.bodyToString())).get("data");
    if (!Arrays.equals(Jwe.parts(jwe).iv(), s.iv())) throw new IllegalStateException("IV distinto de x-iv");
    return Jwe.decryptDir(jwe, s.key(), s.iv(), null);
  }

  public static void main(String[] a) throws Exception {
    Fake.init();
    // Request capturado (cifrado por la app real): x-key K0 / x-iv I0, data cifrado con su llave
    Environment app = env("ALEATORIA", false, "BODY_JSON_FIELD");
    var plainReq = Fake.req("gk-qa.mibanco.test", true, "POST /gk/api/v1/pagos HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\nContent-Type: application/json\r\n\r\n{\"cuenta\":\"2200123456\",\"monto\":10}");
    Transport.Wire appWire = new Transport(app).seal(plainReq);
    HttpRequest captured = appWire.request();
    String K0 = captured.headerValue("x-key"), I0 = captured.headerValue("x-iv");
    String aesB64 = B64.url(appWire.session().key());

    // 1) CAPTURADA con la privada del gatekeeper: todas las pruebas reenvían K0/I0 y data va cifrado con esa llave
    Environment cap = env("CAPTURADA", true, "BODY_JSON_FIELD");
    Transport tr = new Transport(cap);
    String plain = tr.unwrap(captured);
    HttpRequest logical = tr.logicalFrom(captured, plain);
    Set<String> keys = new HashSet<>(), ivs = new HashSet<>();
    boolean allOk = true;
    for (String monto : List.of("10", "-1", "0", "99999")) {
      HttpRequest w = tr.seal(logical.withBody(plain.replace("\"monto\":10", "\"monto\":" + monto))).request();
      keys.add(w.headerValue("x-key")); ivs.add(w.headerValue("x-iv"));
      allOk &= server(w, cap.hybrid).contains("\"monto\":" + monto);
    }
    p("[CAPTURADA + privada QA] x-key iguales al capturado: " + (keys.size() == 1 && keys.contains(K0)) + " · x-iv: " + (ivs.size() == 1 && ivs.contains(I0))
        + " · el gatekeeper descifra cada data con ese x-key: " + allOk);

    // 2) CAPTURADA sin la privada: el usuario entrega la llave AES del request
    Transport tr2 = new Transport(env("CAPTURADA", false, "BODY_JSON_FIELD"));
    tr2.adoptCaptured(captured, aesB64);
    HttpRequest w2 = tr2.seal(tr2.logicalFrom(captured, "{\"cuenta\":\"2200123456\",\"monto\":-5}")).request();
    p("[CAPTURADA + llave AES ingresada] x-key=K0: " + K0.equals(w2.headerValue("x-key")) + " · x-iv=I0: " + I0.equals(w2.headerValue("x-iv"))
        + " · gatekeeper: " + server(w2, cap.hybrid));
    // Llave como texto Base64 estándar también vale
    Transport tr2b = new Transport(env("CAPTURADA", false, "BODY_JSON_FIELD"));
    tr2b.adoptCaptured(captured, B64.std(appWire.session().key()));
    p("   llave en Base64 estándar aceptada: " + tr2b.hasFixedSession());

    // 3) ALEATORIA (o forzada en la corrida): x-key/x-iv nuevos en cada request
    Transport tr3 = new Transport(cap).sessionMode(Hybrid.SessionMode.RANDOM);
    tr3.unwrap(captured);
    Set<String> k3 = new HashSet<>();
    for (int i = 0; i < 3; i++) k3.add(tr3.seal(tr3.logicalFrom(captured, plain)).request().headerValue("x-key"));
    p("[ALEATORIA forzada en la corrida] 3 requests → " + k3.size() + " x-key distintos, ninguno es K0: " + !k3.contains(K0));

    // 4) Pruebas del gatekeeper con la base capturada
    Profile prof = new Profile(); prof.modules.add(Profile.M_JWE);
    Context c = new Context(logical, prof, Profile.Mode.MICRO, tr, Set.of());
    List<TestCase> ts = new ArrayList<>();
    HybridTests.generate(c, captured, ts);
    long usesK0 = ts.stream().filter(t -> t.wireOverride != null && K0.equals(t.wireOverride.headerValue("x-key"))).count();
    p("[Pruebas del gatekeeper] " + ts.size() + " generadas, " + usesK0 + " reenvían el x-key capturado (las demás lo quitan o lo alteran a propósito)");

    // 5) Repeater: editar el texto plano conserva K0/I0 en modo CAPTURADA; cambia en ALEATORIA
    LiveCrypto lc = new LiveCrypto(() -> List.of(cap));
    HttpRequest re = lc.reencrypt(captured, "{\"cuenta\":\"2200123456\",\"monto\":7}");
    p("[Repeater, CAPTURADA] x-key se conserva: " + K0.equals(re.headerValue("x-key")) + " · gatekeeper: " + server(re, cap.hybrid));
    Environment rnd = env("ALEATORIA", true, "BODY_JSON_FIELD");
    HttpRequest re2 = new LiveCrypto(() -> List.of(rnd)).reencrypt(captured, "{\"cuenta\":\"2200123456\",\"monto\":7}");
    p("[Repeater, ALEATORIA] x-key nuevo: " + !K0.equals(re2.headerValue("x-key")) + " · gatekeeper: " + server(re2, cap.hybrid));

    // 6) Parámetros como JWE con x-key/x-iv capturados
    Environment pApp = env("ALEATORIA", false, "PARAMS_JWE");
    var get = Fake.req("gk-qa.mibanco.test", true, "GET /gk/api/v1/cuentas?cuenta=2200123456 HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\n\r\n");
    Transport.Wire gw = new Transport(pApp).seal(get);
    Transport tp = new Transport(env("CAPTURADA", true, "PARAMS_JWE"));
    HttpRequest lg = tp.logicalFrom(tp.unwrapParams(gw.request()), null);
    HttpRequest w6 = tp.seal(lg.withPath("/gk/api/v1/cuentas?cuenta=9999")).request();
    Hybrid.Session s6 = Hybrid.recover(w6.headerValue("x-key"), w6.headerValue("x-iv"), cap.hybrid, Pem.privateKey("/tmp/keys/gk-pkcs8.pem"));
    String q = w6.path().substring(w6.path().indexOf("cuenta=") + 7);
    p("[PARAMS_JWE, CAPTURADA] x-key se conserva: " + gw.request().headerValue("x-key").equals(w6.headerValue("x-key"))
        + " · parámetro descifrado: " + Jwe.decryptDir(java.net.URLDecoder.decode(q, "UTF-8"), s6.key(), s6.iv(), null));
  }
}
