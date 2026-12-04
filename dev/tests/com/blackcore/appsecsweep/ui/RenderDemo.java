package com.blackcore.appsecsweep.ui;
import com.blackcore.appsecsweep.core.*;
import java.util.*;
public class RenderDemo {
  public static void main(String[] a) throws Exception {
    List<Result> rs = new ArrayList<>(); Random rnd = new Random(7); int id=0;
    String[][] eps = {{"POST api-qa.banco.test/api/v1/transferencias","Vía APIM (auto)","QA APIM","Spring Boot"},
      {"GET api-qa.banco.test/api/v1/cuentas/{id}/movimientos","Vía APIM (auto)","QA APIM","Spring Boot"},
      {"POST gk-qa.banco.test/gk/api/v1/pagos","Micro directo / dominio (auto)","QA gatekeeper (JWE RSA-OAEP-256/A256GCM)","Spring Boot, Envoy / Istio"},
      {"GET web-qa.banco.test/shopping_cart/added","Aplicación web (auto)","-","Ruby on Rails, Nginx"},
      {"GET ms-clientes.qa.test/*","Micro directo / dominio (auto)","-",""}};
    String[][] mods = {{"CHARS","JSON_TYPES","MASS_ASSIGNMENT","PARAM_POLLUTION","HEADERS","METHOD","JSON_STRUCTURE","WEB_SECURITY"},
      {"CHARS","PATH_ID","HEADERS","METHOD","AUTHZ","PARAM_POLLUTION","WEB_SECURITY"},
      {"CHARS","JSON_TYPES","JWE_GATEKEEPER","HEADERS","MASS_ASSIGNMENT","METHOD"},
      {"CHARS","ENCODED_ID","COOKIES","PARAM_POLLUTION","WEB_SECURITY","METHOD"},
      {"DISCOVERY"}};
    for (int e=0;e<eps.length;e++) {
      for (String tech: eps[e][3].split(", ")) if(!tech.isEmpty()) rs.add(r(++id, eps[e], "TECH", Result.Verdict.INFO, tech));
      for (String m: mods[e]) { int n = 4+rnd.nextInt(30);
        for (int i=0;i<n;i++){ int x=rnd.nextInt(100); Result.Verdict v = x<70?Result.Verdict.CONTROL_OK: x<85?Result.Verdict.INFO: x<95?Result.Verdict.REVISAR:Result.Verdict.FALLA;
          if (m.equals("JWE_GATEKEEPER")) v = i==2?Result.Verdict.FALLA:Result.Verdict.CONTROL_OK;
          rs.add(r(++id, eps[e], m, v, "x")); } }
    }
    var d = SummaryPainter.Data.from(rs);
    javax.imageio.ImageIO.write(SummaryPainter.render(d, "HU-4821 Transferencias interbancarias", 1.0), "png", new java.io.File("/tmp/summary.png"));
    System.out.println("ok " + SummaryPainter.size(d));
  }
  static Result r(int id, String[] ep, String mod, Result.Verdict v, String payload){ Result r=new Result(); r.id=id; r.endpoint=ep[0]; r.mode=ep[1]; r.environment=ep[2];
    r.test=new TestCase(mod,"X","p",payload,null,TestCase.Expect.PROBE,""); r.verdict=v; r.reason=""; return r; }
}
