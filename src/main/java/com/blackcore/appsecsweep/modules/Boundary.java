package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;
import com.blackcore.appsecsweep.util.Json;

import java.util.*;
import java.util.function.Function;

/**
 * Valores límite y lógica de negocio según el tipo de dato detectado:
 * números (negativos, cero, desbordes, decimales, notación científica), fechas inválidas,
 * correos, booleanos y literales especiales. En campos monetarios, aceptar negativos/cero se marca para revisar.
 */
public final class Boundary {
    private Boundary() {}

    public static final String MONEY_NOTE = "Monetario";

    public static void generate(Context c, List<TestCase> out) {
        if (!c.on(Profile.M_BOUNDARY)) return;

        if (c.markers != null && !c.markers.isEmpty()) {
            for (Markers.Point p : c.markers.points) {
                if (p.where() == Markers.Where.HEADER) continue;
                boolean raw = p.where() == Markers.Where.BODY_JSON_RAW;
                emit(out, "MARCADOR", p.label(), p.label(), p.original(), raw,
                        v -> c.markers.with(p, v), t -> raw ? c.markers.withRaw(p, t) : c.markers.with(p, t));
            }
            return;
        }
        if (c.json != null) {
            List<List<Object>> leaves = new ArrayList<>();
            Json.leafPaths(c.json, new ArrayList<>(), leaves);
            for (List<Object> path : leaves) {
                Object o = Json.get(c.json, path);
                boolean num = o instanceof Json.Num;
                String ov = o == null ? "" : o.toString();
                if (o instanceof Boolean) {
                    for (String l : new String[]{"\"true\"", "1", "0", "\"si\"", "null"})
                        out.add(new TestCase(Profile.M_BOUNDARY, "JSON", Json.pathToString(path), l,
                                c.base.withBody(Json.write(Json.with(c.json, path, new Json.Raw(l)))), Expect.PROBE, "Booleano alterado"));
                    continue;
                }
                emit(out, "JSON", Json.pathToString(path), Json.leafName(path), ov, num,
                        v -> c.base.withBody(Json.write(Json.with(c.json, path, v))),
                        t -> c.base.withBody(Json.write(Json.with(c.json, path, new Json.Raw(t)))));
            }
        }
        for (ParsedHttpParameter prm : c.base.parameters()) {
            HttpParameterType type = prm.type();
            if (type != HttpParameterType.URL && type != HttpParameterType.BODY) continue;
            String loc = type == HttpParameterType.URL ? "QUERY" : "FORM";
            Function<String, HttpRequest> b = v -> c.base.withUpdatedParameters(InputMutators.param(type, prm.name(), v));
            emit(out, loc, prm.name(), prm.name(), InputMutators.urlDecode(prm.value()), false, b, b);
        }
    }

    /**
     * @param numericRaw si el valor es un número JSON sin comillas (los tokens se insertan crudos)
     * @param asText     construye el request con el valor como texto
     * @param asToken    construye el request con el valor como token crudo (o texto si no aplica)
     */
    private static void emit(List<TestCase> out, String loc, String param, String name, String o, boolean numericRaw,
                             Function<String, HttpRequest> asText, Function<String, HttpRequest> asToken) {
        boolean money = Payloads.MONEY.matcher(name).matches();
        boolean numeric = numericRaw || o.matches("-?\\d+(\\.\\d+)?");
        if (numeric) {
            for (String[] n : Payloads.NUMBERS) {
                boolean negOrZero = n[0].startsWith("-") || n[0].equals("0");
                boolean overflow = n[1].contains("+ 1") || n[1].contains("- 1") || n[1].contains("desborde");
                Expect e = overflow ? Expect.REJECT : Expect.PROBE;
                String note = money && negOrZero ? MONEY_NOTE + ": valor negativo o cero" : overflow ? "Desborde numérico" : "Valor límite";
                out.add(new TestCase(Profile.M_BOUNDARY, loc, param, n[1], asToken.apply(n[0]), e, note));
            }
            for (String s : Payloads.NUMBER_STRINGS) {
                String v = s.startsWith("١٠") ? "١٠" : s;
                boolean bad = v.equals("NaN") || v.contains("Infinity");
                out.add(new TestCase(Profile.M_BOUNDARY, loc, param, "\"" + s + "\"", asText.apply(v), bad ? Expect.REJECT : Expect.PROBE,
                        bad ? "Valor no numérico" : "Formato numérico alternativo"));
            }
            return;
        }
        if (Payloads.DATE.matcher(o).matches()) {
            for (String d : Payloads.DATES) {
                boolean invalid = d.contains("02-30") || d.contains("-13-") || d.startsWith("0000") || d.contains("25:61") || d.equals("hoy");
                out.add(new TestCase(Profile.M_BOUNDARY, loc, param, d, asText.apply(d), invalid ? Expect.REJECT : Expect.PROBE,
                        invalid ? "Fecha inválida" : "Fecha límite / formato alterno"));
            }
            return;
        }
        if (o.contains("@") && o.indexOf('@') > 0) {
            for (String m : Payloads.EMAILS)
                out.add(new TestCase(Profile.M_BOUNDARY, loc, param, m.replace("\r\n", "\\r\\n").length() > 60 ? m.substring(0, 20) + "… (largo)" : m.replace("\r\n", "\\r\\n"),
                        asText.apply(m), m.contains("\r\n") || !m.contains(".") || m.startsWith("@") ? Expect.REJECT : Expect.PROBE, "Correo límite"));
            return;
        }
        for (String l : Payloads.LITERALS)
            out.add(new TestCase(Profile.M_BOUNDARY, loc, param, "\"" + l + "\"", asText.apply(l), Expect.PROBE, "Literal especial como texto"));
        out.add(new TestCase(Profile.M_BOUNDARY, loc, param, "espacios alrededor", asText.apply("  " + o + "  "), Expect.PROBE, "Espacios sin recortar"));
        out.add(new TestCase(Profile.M_BOUNDARY, loc, param, "MAYÚSCULAS", asText.apply(o.toUpperCase(Locale.ROOT)), Expect.PROBE, "Sensibilidad a mayúsculas"));
    }
}
