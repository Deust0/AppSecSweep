package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.Transport;
import com.blackcore.appsecsweep.util.Json;

import java.util.Set;

/** Datos compartidos por todos los módulos al generar pruebas. */
public final class Context {
    public final HttpRequest base;      // request lógico (texto plano)
    public final Profile profile;
    public final Profile.Mode mode;     // modo ya resuelto (nunca AUTO)
    public final Transport transport;
    public final Set<String> technologies;
    public final String body;
    public final Object json;           // cuerpo parseado o null
    /** Puntos marcados por el usuario (§…§ o selección); null o vacío = automático. */
    public Markers markers;

    public Context(HttpRequest base, Profile profile, Profile.Mode mode, Transport transport, Set<String> technologies) {
        this.base = base;
        this.profile = profile;
        this.mode = mode;
        this.transport = transport;
        this.technologies = technologies;
        this.body = base.bodyToString() == null ? "" : base.bodyToString();
        Object j = null;
        if (Json.looksLikeJson(body)) {
            try { j = Json.parse(body); } catch (Exception ignored) { }
        }
        this.json = j;
    }

    public boolean on(String module) { return profile.modules.contains(module); }
}
