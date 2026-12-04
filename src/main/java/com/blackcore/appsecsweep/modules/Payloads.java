package com.blackcore.appsecsweep.modules;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Diccionarios de payloads. Todos son de detección y no disruptivos:
 * - Sin sleep/benchmark, sin JNDI/LDAP externos, sin callbacks a dominios de terceros.
 * - Los dominios usados terminan en .invalid (RFC 2606: nunca resuelven).
 * - Los indicadores son valores calculados (ej. 1337*13 = 17381) que NO aparecen en el payload,
 *   para no confundir un simple reflejo con una ejecución.
 */
public final class Payloads {
    private Payloads() {}

    /** Resultado de 1337*13: si aparece en la respuesta (y no en la línea base), la expresión se evaluó. */
    public static final String CALC = "17381";
    public static final String CANARY_DOMAIN = "appsec-sweep.invalid";

    /** Caracteres y secuencias para el fuzzing uno a uno: {valor, etiqueta}. */
    public static final String[][] CHARS = {
            {"'", "'"}, {"\"", "\""}, {"`", "`"}, {"<", "<"}, {">", ">"}, {";", ";"}, {"|", "|"},
            {"&", "&"}, {"$", "$"}, {"%", "%"}, {"\\", "\\"}, {"/", "/"}, {"{", "{"}, {"}", "}"},
            {"[", "["}, {"]", "]"}, {"(", "("}, {")", ")"}, {"*", "*"}, {"?", "?"}, {"!", "!"},
            {"#", "#"}, {"^", "^"}, {"~", "~"}, {"=", "="}, {"+", "+"}, {",", ","}, {":", ":"},
            {"@", "@"}, {".", "."}, {"-", "-"}, {"_", "_"},
            {"\u0000", "\\0 (nulo)"}, {"\n", "\\n"}, {"\r", "\\r"}, {"\r\n", "\\r\\n"}, {"\t", "\\t"}, {"\b", "\\b"},
            {" ", "espacio"}, {"%00", "%00 literal"}, {"%0d%0a", "%0d%0a literal"}, {"\\u0000", "\\u0000 literal"},
            {"../", "../"}, {"..\\", "..\\"}, {"&lt;", "&lt; (entidad)"}, {"&#x27;", "&#x27; (entidad)"},
            {"‮", "U+202E (RTL)"}, {"﻿", "U+FEFF (BOM)"}, {"​", "U+200B (ancho cero)"},
            {" ", "U+2028 (sep. línea)"}, {"\u0085", "U+0085 (NEL)"}, {" ", "U+00A0 (espacio duro)"},
            {"ñ", "ñ"}, {"á", "á"}, {"é", "e + acento combinado"}, {"а", "а cirílica (homoglifo)"},
            {"😀", "emoji"}, {"👨‍💻", "emoji ZWJ"}, {"＜", "＜ ancho completo"},
            {"＇", "＇ ancho completo"}, {"İ", "İ"}, {"ſ", "ſ (s larga)"}, {"�", "U+FFFD"}
    };

    /** Sondas de reflejo (XSS) para contextos web. */
    public static final String[] REFLECTION = {"<asw>", "\"asw'", "</script><asw>", "<svg/onload=asw>", "javascript:asw", "'-asw-'"};

    public static final String LONG_VALUE = "A".repeat(5000);

    /** Tipo de inyección con sus indicadores. */
    public record Injection(String category, String payload, List<String> indicators, Ctx ctx) {}

    /** Dónde aplica: cualquier valor, solo parámetros tipo URL, o como token JSON crudo. */
    public enum Ctx { ANY, URL_PARAM, JSON_RAW }

    static final List<String> SQL_ERRORS = List.of("you have an error in your sql syntax", "warning: mysql", "mysqli", "mysql_fetch",
            "unclosed quotation mark", "quoted string not properly terminated", "ora-00933", "ora-01756", "ora-00936", "pls-00",
            "psqlexception", "pg_query", "syntax error at or near", "unterminated quoted string", "sqlite3::", "sqlite_error",
            "sqlstate[", "odbc microsoft access", "jdbc.sqlserverexception", "db2 sql error", "sql command not properly ended",
            "org.hibernate.exception", "invalid column name", "conversion failed when converting");
    static final List<String> NOSQL_ERRORS = List.of("mongoerror", "mongoservererror", "casterror", "bsontype", "$where", "unknown operator");
    public static final List<String> FILE_INDICATORS = List.of("root:x:0:0", "root:*:0:0", "daemon:x:1:", "[fonts]", "for 16-bit app support", "[boot loader]", "[extensions]",
            "<web-app", "spring.datasource", "-----begin");
    static final List<String> LDAP_ERRORS = List.of("javax.naming", "ldapexception", "invalid dn syntax", "bad search filter");
    static final List<String> XPATH_ERRORS = List.of("xpathexception", "xmlxpatheval", "invalid predicate", "unterminated string literal");
    static final List<String> SSRF_INDICATORS = List.of("ami-id", "instance-id", "computemetadata", "root:x:0:0", "connection refused", "no route to host");
    static final List<String> CALC_IND = List.of(CALC);

    public static final List<Injection> INJECTIONS = new ArrayList<>();
    static {
        // Inyección de plantillas (SSTI) / expresiones (EL, SpEL, OGNL, Thymeleaf, Razor, ERB, Jinja, Freemarker)
        for (String p : List.of("{{1337*13}}", "${1337*13}", "#{1337*13}", "*{1337*13}", "<%= 1337*13 %>", "[[${1337*13}]]",
                "@(1337*13)", "{{=1337*13}}", "${{1337*13}}", "%{1337*13}", "{1337*13}", "<#assign x=1337*13>${x}"))
            INJECTIONS.add(new Injection("SSTI / expresiones", p, CALC_IND, Ctx.ANY));
        // SQL (detección por error, sin retardos)
        for (String p : List.of("'", "''", "\"", "')", "'))", "';--", "' OR '1'='1", "' AND '1'='2", "1 OR 1=1", "1' ORDER BY 99--",
                "' UNION SELECT NULL--", "\\'", "%27", "1;", "1)"))
            INJECTIONS.add(new Injection("SQL", p, SQL_ERRORS, Ctx.ANY));
        // NoSQL
        for (String p : List.of("'; return true; var x='", "{\"$gt\":\"\"}", "[$ne]", "true, $where: '1 == 1'"))
            INJECTIONS.add(new Injection("NoSQL", p, NOSQL_ERRORS, Ctx.ANY));
        INJECTIONS.add(new Injection("NoSQL", "{\"$ne\":null}", NOSQL_ERRORS, Ctx.JSON_RAW));
        INJECTIONS.add(new Injection("NoSQL", "{\"$regex\":\".*\"}", NOSQL_ERRORS, Ctx.JSON_RAW));
        // Comandos (por resultado aritmético, sin sleep)
        for (String p : List.of(";expr 1337 \\* 13", "|expr 1337 \\* 13", "$(expr 1337 \\* 13)", "`expr 1337 \\* 13`",
                "&& expr 1337 \\* 13", "& set /a 1337*13", "\nexpr 1337 \\* 13"))
            INJECTIONS.add(new Injection("Comandos", p, CALC_IND, Ctx.ANY));
        // LDAP / XPath
        for (String p : List.of("*)(uid=*))(|(uid=*", "*)(|(objectClass=*)", "\\2a"))
            INJECTIONS.add(new Injection("LDAP", p, LDAP_ERRORS, Ctx.ANY));
        for (String p : List.of("' or '1'='1", "') or ('1'='1", "count(/*)"))
            INJECTIONS.add(new Injection("XPath", p, XPATH_ERRORS, Ctx.ANY));
        // CRLF / cabeceras (indicador: cabecera X-Asw-Crlf en la respuesta)
        for (String p : List.of("\r\nX-Asw-Crlf: 1", "\nX-Asw-Crlf: 1", "嘊嘍X-Asw-Crlf: 1"))
            INJECTIONS.add(new Injection("CRLF", p, List.of("header:x-asw-crlf"), Ctx.ANY));
        // Formato
        for (String p : List.of("%s%s%s%s%s", "%x%x%x%x", "%n", "{0}{1}"))
            INJECTIONS.add(new Injection("Cadena de formato", p, List.of(), Ctx.ANY));
        // Redirección abierta / SSRF (solo parámetros con forma de URL)
        for (String p : List.of("https://" + CANARY_DOMAIN + "/", "//" + CANARY_DOMAIN, "/\\" + CANARY_DOMAIN, "https:" + CANARY_DOMAIN,
                "/%09/" + CANARY_DOMAIN))
            INJECTIONS.add(new Injection("Redirección abierta", p, List.of("location:" + CANARY_DOMAIN), Ctx.URL_PARAM));
        for (String p : List.of("http://127.0.0.1:1/", "http://169.254.169.254/latest/meta-data/", "http://[::1]:1/"))
            INJECTIONS.add(new Injection("SSRF (solo red local del servidor)", p, SSRF_INDICATORS, Ctx.URL_PARAM));
    }

    /** Nombres de parámetro que suelen llevar URLs. */
    public static final Pattern URL_PARAM = Pattern.compile("(?i).*(url|uri|redirect|redir|next|return|continue|dest|destination|target|goto|"
            + "callback|link|forward|out|view|image|img|file|path|src|href|endpoint|webhook)$");

    /** Campos monetarios o de cantidad: valores negativos/cero aceptados = posible falla de lógica de negocio. */
    public static final Pattern MONEY = Pattern.compile("(?i).*(monto|amount|valor|importe|precio|price|cantidad|qty|quantity|total|saldo|"
            + "balance|tasa|rate|cuota|pago|payment|limite|limit|descuento|discount)$");

    /** Valores límite para números: {token JSON crudo, etiqueta}. */
    public static final String[][] NUMBERS = {
            {"-1", "-1"}, {"0", "0"}, {"-0.01", "-0.01"}, {"0.001", "0.001 (3 decimales)"}, {"0.0000001", "decimal mínimo"},
            {"2147483647", "int32 máx"}, {"2147483648", "int32 máx + 1"}, {"-2147483649", "int32 mín - 1"},
            {"9223372036854775807", "int64 máx"}, {"9223372036854775808", "int64 máx + 1"}, {"1e2", "1e2 (científica)"},
            {"1E+400", "desborde double"}, {"-0", "-0"}, {"1.0", "1.0"}, {"00000001", "ceros a la izquierda (texto)"}
    };
    /** Representaciones de número como texto. */
    public static final String[] NUMBER_STRINGS = {"NaN", "Infinity", "-Infinity", "0x10", "1,000.00", "1.000,00", " 10", "10 ", "١٠ (dígitos arábigos)", "1_000"};
    /** Fechas límite. */
    public static final String[] DATES = {"2026-02-30", "2026-13-01", "0000-00-00", "9999-12-31", "1900-01-01", "1970-01-01T00:00:00Z",
            "2026-12-31T25:61:00Z", "31/12/2026", "12/31/2026", "2026-1-1", "hoy"};
    /** Correos límite. */
    public static final String[] EMAILS = {"a@b", "@" + CANARY_DOMAIN, "usuario@" + CANARY_DOMAIN + "\r\nBcc: x@" + CANARY_DOMAIN,
            "\"a b\"@" + CANARY_DOMAIN, "a".repeat(250) + "@" + CANARY_DOMAIN, "usuario+x@" + CANARY_DOMAIN};
    /** Literales especiales como texto. */
    public static final String[] LITERALS = {"null", "NULL", "undefined", "None", "nil", "true", "false", "[]", "{}", "0", "-1"};

    public static final Pattern DATE = Pattern.compile("\\d{4}-\\d{2}-\\d{2}.*|\\d{2}/\\d{2}/\\d{4}");
}
