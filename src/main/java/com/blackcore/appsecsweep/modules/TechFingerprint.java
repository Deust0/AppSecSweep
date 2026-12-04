package com.blackcore.appsecsweep.modules;

import java.util.*;

/** Identifica la tecnología a partir de cabeceras, cookies y contenido de las respuestas. */
public final class TechFingerprint {
    private TechFingerprint() {}

    /** Nombres visibles de cada tecnología. */
    public static final Map<String, String> NAMES = new LinkedHashMap<>();
    static {
        NAMES.put("spring", "Spring Boot");
        NAMES.put("java", "Java (Servlet)");
        NAMES.put("tomcat", "Apache Tomcat");
        NAMES.put("php", "PHP");
        NAMES.put("laravel", "Laravel");
        NAMES.put("nginx", "Nginx");
        NAMES.put("apache", "Apache httpd");
        NAMES.put("aspnet", "ASP.NET / IIS");
        NAMES.put("node", "Node.js / Express");
        NAMES.put("next", "Next.js");
        NAMES.put("django", "Django");
        NAMES.put("rails", "Ruby on Rails");
        NAMES.put("wordpress", "WordPress");
        NAMES.put("envoy", "Envoy / Istio");
        NAMES.put("kong", "Kong Gateway");
        NAMES.put("azure-apim", "Azure API Management");
        NAMES.put("cloudflare", "Cloudflare");
        NAMES.put("akamai", "Akamai");
    }

    public static String name(String key) { return NAMES.getOrDefault(key, key); }

    /**
     * @param headers cabeceras en minúsculas (varias con "\n")
     * @param body    cuerpo de la respuesta
     * @param into    tecnología → evidencia (se acumula entre varias respuestas)
     */
    public static void detect(Map<String, String> headers, String body, Map<String, String> into) {
        String server = low(headers.get("server"));
        String powered = low(headers.get("x-powered-by"));
        String cookies = low(headers.get("set-cookie"));
        String b = body == null ? "" : body.length() > 200_000 ? body.substring(0, 200_000).toLowerCase(Locale.ROOT) : body.toLowerCase(Locale.ROOT);

        if (headers.containsKey("x-application-context")) put(into, "spring", "Cabecera X-Application-Context");
        if (b.contains("whitelabel error page")) put(into, "spring", "Página 'Whitelabel Error Page'");
        if (b.contains("\"timestamp\"") && b.contains("\"status\"") && b.contains("\"error\"") && b.contains("\"path\""))
            put(into, "spring", "Error JSON por defecto de Spring (timestamp/status/error/path)");
        if (cookies.contains("jsessionid")) put(into, "java", "Cookie JSESSIONID");
        if (server.contains("tomcat") || server.contains("coyote")) put(into, "tomcat", "Server: " + headers.get("server"));
        if (b.contains("apache tomcat")) put(into, "tomcat", "Página de error de Apache Tomcat");
        if (powered.contains("php")) put(into, "php", "X-Powered-By: " + headers.get("x-powered-by"));
        if (cookies.contains("phpsessid")) put(into, "php", "Cookie PHPSESSID");
        if (cookies.contains("laravel_session")) put(into, "laravel", "Cookie laravel_session");
        if (cookies.contains("xsrf-token") && cookies.contains("_session")) put(into, "laravel", "Cookies XSRF-TOKEN + *_session");
        if (server.contains("nginx")) put(into, "nginx", "Server: " + headers.get("server"));
        if (b.contains("<center>nginx")) put(into, "nginx", "Página de error de Nginx");
        if (server.contains("apache") && !server.contains("coyote")) put(into, "apache", "Server: " + headers.get("server"));
        if (server.contains("microsoft-iis") || headers.containsKey("x-aspnet-version") || powered.contains("asp.net")
                || cookies.contains("asp.net_sessionid") || b.contains("__viewstate"))
            put(into, "aspnet", "Server/X-Powered-By/cookies de ASP.NET");
        if (powered.contains("express") || cookies.contains("connect.sid")) put(into, "node", "X-Powered-By Express / connect.sid");
        if (powered.contains("next.js") || b.contains("/_next/static/")) put(into, "next", "X-Powered-By Next.js / recursos _next");
        if (cookies.contains("csrftoken") || b.contains("csrfmiddlewaretoken")) put(into, "django", "Cookie csrftoken / csrfmiddlewaretoken");
        if (headers.containsKey("x-runtime") || b.contains("name=\"csrf-param\"") || cookies.contains("_session_id"))
            put(into, "rails", "X-Runtime / csrf-param de Rails");
        if (b.contains("/wp-content/") || b.contains("/wp-includes/")) put(into, "wordpress", "Rutas wp-content");
        if (server.contains("envoy") || headers.containsKey("x-envoy-upstream-service-time")) put(into, "envoy", "Cabeceras de Envoy");
        if (headers.containsKey("x-kong-upstream-latency") || low(headers.get("via")).contains("kong")) put(into, "kong", "Cabeceras de Kong");
        for (String h : headers.keySet())
            if (h.startsWith("ocp-apim") || h.equals("apim-request-id")) { put(into, "azure-apim", "Cabecera " + h); break; }
        if (headers.containsKey("cf-ray")) put(into, "cloudflare", "Cabecera CF-Ray");
        if (server.contains("akamai") || headers.containsKey("x-akamai-transformed")) put(into, "akamai", "Cabeceras de Akamai");
    }

    private static void put(Map<String, String> m, String k, String ev) { m.putIfAbsent(k, ev); }

    private static String low(String s) { return s == null ? "" : s.toLowerCase(Locale.ROOT); }
}
