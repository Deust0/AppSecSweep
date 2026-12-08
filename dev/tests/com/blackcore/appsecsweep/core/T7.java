package com.blackcore.appsecsweep.core;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.core.flow.*;
import com.blackcore.appsecsweep.crypto.*;
import com.blackcore.appsecsweep.util.Json;

import java.util.*;

/** Flujos: generación (1-3 por request) y ejecución contra un backend simulado con fallas conocidas. */
public class T7 {
  static void p(Object o) { System.out.println(o); }
  static final List<HttpHeader> JSON = List.of(new Fake.H("Content-Type", "application/json"));
  static final Set<String> seenKeys = new HashSet<>();

  /** Backend simulado: IDOR, acepta sin auth en /saldo, acepta montos negativos, error SQL con comilla impar, gatekeeper sin anti-replay. */
  public static Fake.Resp server(HttpRequest r, Environment gk) {
    String path = r.path(), body = r.bodyToString() == null ? "" : r.bodyToString();
    if (path.startsWith("/gk/")) {
      try {
        Hybrid.Config c = gk.hybrid;
        Hybrid.Session s = Hybrid.recover(r.headerValue(c.keyName), r.headerValue(c.ivName), c, c.capturePrivateKey);
        String jwe = (String) ((Map<?, ?>) Json.parse(body)).get("data");
        if (!Arrays.equals(Jwe.parts(jwe).iv(), s.iv())) return new Fake.Resp(400, JSON, "{\"error\":\"iv\"}");
        Jwe.decryptDir(jwe, s.key(), s.iv(), null);
        return new Fake.Resp(200, JSON, "{\"data\":\"" + Jwe.encryptDir("{\"ok\":true}", s.key(), s.iv(), null) + "\"}"); // sin anti-replay
      } catch (Exception e) { return new Fake.Resp(400, JSON, "{\"error\":\"crypto\"}"); }
    }
    if (path.contains("/cuentas/")) {
      String id = path.replaceAll(".*/cuentas/(\\d+).*", "$1");
      return new Fake.Resp(200, JSON, "{\"cuenta\":\"" + id + "\",\"titular\":\"" + (id.equals("2200123456") ? "Ana" : "Pedro") + "\",\"saldo\":15.2}"); // IDOR y sin auth
    }
    if (path.startsWith("/api/v1/pagos")) {
      if (r.headerValue("Authorization") == null) return new Fake.Resp(401, JSON, "{\"error\":\"unauthorized\"}");
      String ref = String.valueOf(((Map<?, ?>) Json.parse(body)).get("referencia"));
      long q = ref.chars().filter(ch -> ch == '\'').count();
      if (q % 2 == 1) return new Fake.Resp(500, JSON, "{\"error\":\"ORA-01756: quoted string not properly terminated\"}");
      return new Fake.Resp(200, JSON, "{\"ok\":true,\"estado\":\"APROBADO\"}"); // acepta cualquier monto
    }
    return new Fake.Resp(404, JSON, "{}");
  }

  public static void main(String[] a) throws Exception {
    Fake.init();
    Map<String, Object> h = new LinkedHashMap<>();
    h.put("contenido", "JWE_DIR"); h.put("codificacion", "BASE64URL"); h.put("ubicacionCifrado", "BODY_JSON_FIELD"); h.put("campo", "data");
    h.put("llavePublicaServidor", "/tmp/keys/gk-pub.pem"); h.put("llavePrivadaServidor", "/tmp/keys/gk-pkcs8.pem");
    Map<String, Object> m = new LinkedHashMap<>(); m.put("nombre", "QA GK"); m.put("hosts", List.of("gk-qa.mibanco.test")); m.put("hibrido", h);
    Environment gk = Environment.fromMap(m);

    FlowRunner runner = new FlowRunner(w -> new Fake.RR(w, server(w, gk)),
        req -> req.httpService().host().equals("gk-qa.mibanco.test") ? gk : null);

    var pago = Fake.req("api-qa.mibanco.test", true, "POST /api/v1/pagos HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nContent-Type: application/json\r\n"
        + "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJhZmlybWFkYQ\r\n\r\n"
        + "{\"cuentaOrigen\":\"2200123456\",\"monto\":150.75,\"referencia\":\"ABC\"}");
    var cuenta = Fake.req("api-qa.mibanco.test", true, "GET /api/v1/cuentas/2200123456/saldo HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nAuthorization: Bearer x.y.z\r\n\r\n");
    var gkReq = Fake.req("gk-qa.mibanco.test", true, "POST /gk/api/v1/transferencias HTTP/1.1\r\nHost: gk-qa.mibanco.test\r\nContent-Type: application/json\r\n\r\n{\"cuenta\":\"2200123456\",\"monto\":20}");

    for (var req : List.of(pago, cuenta, gkReq)) {
      Environment env = req == gkReq ? gk : null;
      List<Flow> flows = FlowGenerator.generate(req, env, 3);
      p("\n### " + req.method() + " " + req.path() + " → " + flows.size() + " flujo(s)");
      for (Flow f : flows) {
        Flow back = Flow.listFromJson(Flow.toJson(List.of(f))).get(0); // ida y vuelta JSON
        FlowRunner.Run run = runner.run(back, 0, () -> false);
        p("• " + f.name + "  ⇒  " + run.verdict().label);
        p("  Hipótesis: " + f.hypothesis);
        for (FlowRunner.StepRun s : run.steps())
          p(String.format("   %d. %-42s %s %s", s.index(), s.name(), s.skipped() ? "(omitido)" : "HTTP " + s.status(), s.skipped() ? s.reason() : "→ " + s.verdict().label + " · " + s.reason()));
        p("  Conclusión: " + run.summary());
      }
    }
    // Variables, extractores y JSON path
    Flow f = new Flow(); f.host = "api-qa.mibanco.test"; f.port = 443; f.https = true;
    Flow.Step s1 = new Flow.Step("Consulta", "GET /api/v1/cuentas/{{cta}}/saldo HTTP/1.1\nHost: api-qa.mibanco.test\n\n");
    s1.extract.add(new Flow.Extractor("titular", "BODY", "$.titular"));
    s1.extract.add(new Flow.Extractor("saldo", "BODY", "\"saldo\":([0-9.]+)"));
    Flow.Step s2 = new Flow.Step("Usa variables", "GET /api/v1/cuentas/$VAR:cta$/saldo?t={{titular}}&s={{saldo}}&st={{paso1.status}} HTTP/1.1\nHost: api-qa.mibanco.test\n\n");
    f.vars.put("cta", "2200123456"); f.steps.add(s1); f.steps.add(s2);
    FlowRunner.Run run = runner.run(f, 0, () -> false);
    p("\nVariables: " + run.steps().get(0).notes() + " · paso 2 envió: " + run.steps().get(1).wire().path());
  }
}
