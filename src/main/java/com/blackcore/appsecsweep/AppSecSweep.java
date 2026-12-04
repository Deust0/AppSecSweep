package com.blackcore.appsecsweep;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import com.blackcore.appsecsweep.core.Engine;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.ui.ConfigDialog;
import com.blackcore.appsecsweep.ui.JweViewer;
import com.blackcore.appsecsweep.ui.MainTab;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * AppSec Sweep — pruebas iniciales automatizadas para tarjetas de seguridad
 * (APIs vía APIM, micros directos, gatekeepers JWE y aplicaciones web).
 */
public class AppSecSweep implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("AppSec Sweep");

        MainTab tab = new MainTab(api);
        Engine engine = new Engine(api, tab);
        tab.setOnStop(engine::cancel);
        int[] restored = tab.loadHistory();
        engine.restoreCounters(restored[0], restored[1]);
        api.userInterface().registerSuiteTab("AppSec Sweep", tab);

        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                List<HttpRequestResponse> selected = new ArrayList<>(event.selectedRequestResponses());
                if (selected.isEmpty()) event.messageEditorRequestResponse().ifPresent(m -> selected.add(m.requestResponse()));
                if (selected.isEmpty()) return List.of();
                Component parent = api.userInterface().swingUtils().suiteFrame();
                // Texto seleccionado en el editor del request = punto de inserción
                int[] selection = event.messageEditorRequestResponse()
                        .filter(m -> m.selectionContext() == MessageEditorHttpRequestResponse.SelectionContext.REQUEST)
                        .flatMap(MessageEditorHttpRequestResponse::selectionOffsets)
                        .map(r -> new int[]{r.startIndexInclusive(), r.endIndexExclusive()})
                        .filter(r -> r[1] > r[0])
                        .orElse(null);

                JMenu menu = new JMenu("AppSec Sweep");
                JMenuItem run = new JMenuItem("Ejecutar validaciones (" + selected.size() + " request" + (selected.size() > 1 ? "s" : "") + ")"
                        + (selection != null ? " — punto: texto seleccionado" : ""));
                run.addActionListener(e -> {
                    Profile p = ConfigDialog.show(api, parent, selected.size(), tab.groups(), tab.activeGroup(), tab.cryptoProfiles());
                    if (p == null) return;
                    List<Engine.Target> targets = new ArrayList<>();
                    for (HttpRequestResponse rr : selected) targets.add(new Engine.Target(rr.request(), selection));
                    engine.runAll(targets, p);
                });
                menu.add(run);
                JMenuItem jwe = new JMenuItem("Ver mensaje cifrado en texto plano / recifrar a Repeater");
                jwe.addActionListener(e -> JweViewer.open(api, parent, selected.get(0), tab.cryptoProfiles()));
                menu.add(jwe);
                return List.of(menu);
            }
        });

        api.extension().registerUnloadingHandler(() -> { engine.shutdown(); tab.shutdown(); });
        api.logging().logToOutput("AppSec Sweep 0.4.2 cargado. Clic derecho sobre un request → AppSec Sweep → Ejecutar validaciones.");
    }
}
