package com.blackcore.appsecsweep.ui;

import burp.api.montoya.MontoyaApi;
import com.blackcore.appsecsweep.Fake;
import com.blackcore.appsecsweep.core.T7;
import com.blackcore.appsecsweep.core.flow.FlowGenerator;

import javax.imageio.ImageIO;
import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.lang.reflect.Method;
import java.util.List;

/** Captura de la pestaña Flujos con flujos generados y ejecutados contra el backend simulado (xvfb-run). */
public class Shots4 {
  public static void main(String[] a) throws Exception {
    Fake.init();
    Shots.sender = w -> new Fake.RR(w, T7.server(w, null));
    MontoyaApi api = Shots.api();
    MainTab[] h = new MainTab[1];
    JFrame[] fr = new JFrame[1];
    SwingUtilities.invokeAndWait(() -> {
      h[0] = new MainTab(api);
      fr[0] = new JFrame("Burp Suite Professional");
      fr[0].setContentPane(h[0]);
      fr[0].setBounds(0, 0, 1600, 1000);
      fr[0].setVisible(true);
    });
    var pago = Fake.req("api-qa.mibanco.test", true, "POST /api/v1/pagos HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nContent-Type: application/json\r\n"
        + "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJhZmlybWFkYQ\r\n\r\n"
        + "{\"cuentaOrigen\":\"2200123456\",\"monto\":150.75,\"referencia\":\"ABC\"}");
    var cuenta = Fake.req("api-qa.mibanco.test", true, "GET /api/v1/cuentas/2200123456/saldo HTTP/1.1\r\nHost: api-qa.mibanco.test\r\nAuthorization: Bearer x.y.z\r\n\r\n");
    var fs = new java.util.ArrayList<>(FlowGenerator.generate(cuenta, null, 3));
    fs.addAll(FlowGenerator.generate(pago, null, 3));
    h[0].showFlows(fs);
    Thread.sleep(800);
    FlowsPanel fp = h[0].flows();
    Method run = FlowsPanel.class.getDeclaredMethod("runFlow", int.class);
    run.setAccessible(true);
    JList<?> list = (JList<?>) Shots.field(fp, "flowList");
    for (int i = list.getModel().getSize() - 1; i >= 0; i--) {
      int k = i;
      SwingUtilities.invokeAndWait(() -> list.setSelectedIndex(k));
      SwingUtilities.invokeAndWait(() -> { try { run.invoke(fp, 0); } catch (Exception e) { throw new RuntimeException(e); } });
      Thread.sleep(700);
    }
    Thread.sleep(800);
    Robot rb = new Robot();
    ImageIO.write(rb.createScreenCapture(new Rectangle(0, 0, 1600, 1000)), "png", new File(a[0]));
    System.exit(0);
  }
}
