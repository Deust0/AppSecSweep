package com.blackcore.appsecsweep.core;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.crypto.Hybrid;
import com.blackcore.appsecsweep.crypto.Jwe;

import java.util.*;

/** Descifrado automático en Burp (LiveCrypto): request, response con la misma llave, cifrado al vuelo y recifrado. */
public class T6 {
  static void p(Object o) { System.out.println(o); }

  static Environment env(String placement, boolean withGatekeeperPriv, String scope) throws Exception {
    Map<String, Object> h = new LinkedHashMap<>();
    h.put("contenido", "JWE_DIR"); h.put("codificacion", "BASE64URL"); h.put("ubicacionCifrado", placement); h.put("campo", "data");
    h.put("alcanceParametros", scope); h.put("respuesta", "SAME_KEY"); h.put("llavePublicaServidor", "/tmp/keys/gk-pub.pem");
    if (withGatekeeperPriv) h.put("llavePrivadaServidor", "/tmp/keys/gk-pkcs8.pem");
    Map<String, Object> m = new LinkedHashMap<>(); m.put("nombre", "QA GK"); m.put("hosts", List.of("gk-qa.mibanco.test")); m.put("hibrido", h);
    return Environment.fromMap(m);
  }

  public static void main(String[] a) throws Exception {
    Fake.init();
    String plain = "{\"cuenta\":\"2200123456\",\"monto\":10.5}";
    var raw = Fake.req("gk-qa.mibanco.test", true, "POST /gk/api/v1/pagos HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\nContent-Type: application/json\r\n"
        + LiveCrypto.ENCRYPT_HEADER + ": 1\r\n\r\n" + plain);

    // 1) Cifrado al vuelo (X-ASW-Cifrar) sin la llave privada del gatekeeper: la respuesta se descifra con la sesión recordada
    Environment e = env("BODY_JSON_FIELD", false, "QUERY");
    LiveCrypto live = new LiveCrypto(() -> List.of(e));
    HttpRequest wire = live.encryptIfMarked(raw);
    p("Cifrado al vuelo: sin cabecera X-ASW-Cifrar=" + (wire.headerValue(LiveCrypto.ENCRYPT_HEADER) == null) + " · x-key=" + (wire.headerValue("x-key") != null)
        + " · body=" + wire.bodyToString().substring(0, Math.min(60, wire.bodyToString().length())) + "…");
    LiveCrypto.Decrypted dq = live.decryptRequest(wire);
    p("Request descifrado (sesión recordada): " + dq.ok() + " → " + dq.plain());
    // El gatekeeper responde con la misma llave/IV
    String xk = wire.headerValue("x-key");
    Hybrid.Session s = Hybrid.recover(xk, wire.headerValue("x-iv"), e.hybrid, com.blackcore.appsecsweep.crypto.Pem.privateKey("/tmp/keys/gk-pkcs8.pem"));
    String respBody = "{\"codigo\":\"00\",\"data\":\"" + Jwe.encryptDir("{\"saldo\":15.2}", s.key(), s.iv(), null) + "\"}";
    var resp = new Fake.Resp(200, List.<HttpHeader>of(new Fake.H("Content-Type", "application/json")), respBody);
    LiveCrypto.Decrypted dr = live.decryptResponse(wire, resp);
    p("Response descifrada (misma llave): " + dr.ok() + " → " + dr.plain());

    // 2) Tráfico del Proxy (cifrado por la app real) con la llave privada del gatekeeper de QA
    Environment eg = env("BODY_JSON_FIELD", true, "QUERY");
    LiveCrypto proxy = new LiveCrypto(() -> List.of(eg));
    LiveCrypto.Decrypted dp = proxy.decryptRequest(wire);
    LiveCrypto.Decrypted dpr = proxy.decryptResponse(wire, resp);
    p("Proxy con privada de QA: request " + dp.ok() + " · response " + dpr.ok() + " → " + dpr.plain());
    p("Log (extracto):\n  " + String.join("\n  ", dp.log().lines().filter(l -> l.startsWith("protected") || l.startsWith("iv") || l.startsWith("tag") || l.startsWith("✔") || l.startsWith("⚠")).toList()));

    // 3) Editor de Repeater: cambio el texto plano → request recifrado con llave/IV nuevos
    HttpRequest re = live.reencrypt(wire, plain.replace("10.5", "-1"));
    p("Recifrado desde el editor: x-key nueva=" + !Objects.equals(re.headerValue("x-key"), xk) + " · descifra=" + live.decryptRequest(re).plain());

    // 4) Parámetros como JWE (GET)
    Environment ep = env("PARAMS_JWE", true, "QUERY");
    LiveCrypto lp = new LiveCrypto(() -> List.of(ep));
    var get = Fake.req("gk-qa.mibanco.test", true, "GET /gk/api/v1/cuentas?cuenta=2200123456&tipo=AHO HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\n" + LiveCrypto.ENCRYPT_HEADER + ": QA GK\r\n\r\n");
    HttpRequest gw = lp.encryptIfMarked(get);
    p("GET cifrado: " + gw.path().substring(0, Math.min(90, gw.path().length())) + "…");
    LiveCrypto.Decrypted dg = lp.decryptRequest(gw);
    p("GET descifrado: " + dg.ok() + " → " + dg.plain());
    HttpRequest gre = lp.reencrypt(gw, "GET /gk/api/v1/cuentas?cuenta=9999&tipo=AHO");
    p("GET recifrado desde el editor → " + lp.decryptRequest(gre).plain());
    p("Request sin cifrar no activa la pestaña: " + !lp.applies(Fake.req("gk-qa.mibanco.test", true, "GET /gk/x?cuenta=1 HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\n\r\n")));
  }
}
