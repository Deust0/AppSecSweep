package com.blackcore.appsecsweep.modules;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.blackcore.appsecsweep.core.Classifier;
import com.blackcore.appsecsweep.core.Profile;
import com.blackcore.appsecsweep.core.TestCase;
import com.blackcore.appsecsweep.core.TestCase.Expect;

import java.util.*;

/**
 * Descubrimiento de directorios y archivos según la tecnología detectada.
 * Se prueba en la raíz y en los prefijos de la ruta del servicio (ej. /api/, /ms-clientes/),
 * comparando contra la respuesta "no encontrado" (soft-404) de cada prefijo.
 */
public final class Discovery {
    private Discovery() {}

    /** Entrada de la lista: ruta relativa, si es sensible y marcadores que confirman el contenido. */
    public record Entry(String path, boolean sensitive, String... markers) {}

    static final Map<String, List<Entry>> LISTS = new LinkedHashMap<>();
    static {
        LISTS.put("generic", List.of(
                new Entry(".git/HEAD", true, "ref: refs/"), new Entry(".git/config", true, "[core]"),
                new Entry(".svn/entries", true), new Entry(".env", true, "DB_", "APP_", "SECRET", "PASSWORD"),
                new Entry(".DS_Store", true, "Bud1"), new Entry("robots.txt", false, "User-agent"),
                new Entry(".well-known/security.txt", false, "Contact"),
                new Entry("swagger-ui.html", false, "swagger"), new Entry("swagger-ui/index.html", false, "swagger"),
                new Entry("swagger.json", false, "\"swagger\"", "\"openapi\""), new Entry("openapi.json", false, "\"openapi\""),
                new Entry("v2/api-docs", false, "\"swagger\""), new Entry("v3/api-docs", false, "\"openapi\""),
                new Entry("api-docs", false, "\"swagger\"", "\"openapi\""), new Entry("graphql", false, "\"errors\"", "graphql"),
                new Entry("backup.zip", true, "PK"), new Entry("docker-compose.yml", true, "services:"),
                new Entry("Dockerfile", true, "FROM "), new Entry("config.json", true, "{"),
                new Entry("metrics", true, "# HELP"), new Entry("health", false, "\"status\""),
                new Entry("server-status", true, "Server Status"), new Entry(".aws/credentials", true, "aws_access_key_id"),
                new Entry("crossdomain.xml", false, "cross-domain-policy"), new Entry("debug", true), new Entry("console", true),
                new Entry(".git/logs/HEAD", true, "commit"), new Entry(".gitignore", false, "/"), new Entry(".env.local", true, "="),
                new Entry(".env.production", true, "="), new Entry(".env.backup", true, "="), new Entry(".env.bak", true, "="),
                new Entry(".hg/hgrc", true, "[paths]"), new Entry(".bzr/README", true, "Bazaar"), new Entry(".vscode/settings.json", true, "{"),
                new Entry(".idea/workspace.xml", true, "<project"), new Entry("config.yml", true, ":"), new Entry("config.yaml", true, ":"),
                new Entry("settings.json", true, "{"), new Entry("appsettings.json", true, "ConnectionStrings", "Logging"),
                new Entry("credentials.json", true, "client_secret", "private_key"), new Entry("secrets.json", true, "{"),
                new Entry("backup.sql", true, "INSERT INTO", "CREATE TABLE"), new Entry("dump.sql", true, "INSERT INTO", "CREATE TABLE"),
                new Entry("db.sql", true, "CREATE TABLE"), new Entry("database.sql", true, "CREATE TABLE"), new Entry("backup.tar.gz", true),
                new Entry("site.zip", true, "PK"), new Entry("www.zip", true, "PK"), new Entry("api.zip", true, "PK"),
                new Entry("swagger-resources", false, "swaggerVersion", "location"), new Entry("api/swagger-ui.html", false, "swagger"),
                new Entry("api/v1/api-docs", false, "\"openapi\"", "\"swagger\""), new Entry("openapi.yaml", false, "openapi:"),
                new Entry("graphiql", false, "graphiql"), new Entry("altair", false, "Altair"), new Entry("playground", false, "GraphQL Playground"),
                new Entry("status", false, "\"status\""), new Entry("info", false, "{"), new Entry("version", false, "version"),
                new Entry("server-info", true, "Server Information"), new Entry("trace", true), new Entry("admin", false),
                new Entry("administrator", false), new Entry("manage", false), new Entry("management", false), new Entry("internal", true),
                new Entry("test", false), new Entry("dev", false), new Entry("phpmyadmin/", true, "phpMyAdmin"), new Entry("adminer.php", true, "Adminer"),
                new Entry(".well-known/openid-configuration", false, "issuer"), new Entry("jwks.json", false, "\"keys\""),
                new Entry(".well-known/jwks.json", false, "\"keys\""), new Entry("sitemap.xml", false, "<urlset")));
        LISTS.put("spring", List.of(
                new Entry("actuator", true, "_links"), new Entry("actuator/env", true, "propertySources", "activeProfiles"),
                new Entry("actuator/heapdump", true, "JAVA PROFILE"), new Entry("actuator/configprops", true, "contexts"),
                new Entry("actuator/mappings", true, "dispatcherServlets", "mappings"), new Entry("actuator/beans", true, "\"beans\""),
                new Entry("actuator/loggers", true, "\"levels\""), new Entry("actuator/threaddump", true, "\"threads\""),
                new Entry("actuator/httptrace", true, "\"traces\""), new Entry("actuator/httpexchanges", true, "\"exchanges\""),
                new Entry("actuator/prometheus", true, "# HELP"), new Entry("actuator/jolokia", true, "\"agent\""),
                new Entry("actuator/gateway/routes", true, "route_id", "predicate"), new Entry("actuator/health", false, "\"status\""),
                new Entry("actuator/info", false, "{"), new Entry("env", true, "propertySources"), new Entry("heapdump", true, "JAVA PROFILE"),
                new Entry("trace", true, "\"traces\""), new Entry("mappings", true, "mappings"), new Entry("jolokia", true, "\"agent\""),
                new Entry("h2-console", true, "H2 Console"),
                new Entry("actuator/auditevents", true, "\"events\""), new Entry("actuator/caches", true, "cacheManagers"),
                new Entry("actuator/conditions", true, "positiveMatches"), new Entry("actuator/scheduledtasks", true, "cron"),
                new Entry("actuator/sessions", true, "sessions"), new Entry("actuator/flyway", true, "flywayBeans"),
                new Entry("actuator/liquibase", true, "liquibaseBeans"), new Entry("actuator/logfile", true, "INFO", "ERROR"),
                new Entry("actuator/startup", true, "timeline"), new Entry("actuator/integrationgraph", true, "nodes"),
                new Entry("actuator/metrics", true, "\"names\""), new Entry("actuator/refresh", false), new Entry("actuator/features", true, "enabled"),
                new Entry("manage/env", true, "propertySources"), new Entry("management/env", true, "propertySources"),
                new Entry("admin/env", true, "propertySources"), new Entry("api/actuator", true, "_links"), new Entry("api/actuator/env", true, "propertySources"),
                new Entry("swagger-ui/", false, "swagger"), new Entry("v3/api-docs/swagger-config", false, "configUrl", "urls"),
                new Entry("application.properties", true, "spring."), new Entry("application.yml", true, "spring:"),
                new Entry("eureka/apps", true, "<applications"), new Entry("hystrix.stream", true, "data:")));
        LISTS.put("tomcat", List.of(
                new Entry("manager/html", true, "Tomcat Web Application Manager"), new Entry("manager/status", true, "Server Status"),
                new Entry("host-manager/html", true, "Host Manager"), new Entry("examples/", true, "Apache Tomcat Examples"),
                new Entry("docs/", false, "Apache Tomcat"), new Entry("WEB-INF/web.xml", true, "<web-app"),
                new Entry("META-INF/MANIFEST.MF", true, "Manifest-Version"), new Entry("..;/manager/html", true, "Tomcat Web Application Manager"),
                new Entry("..;/actuator", true, "_links"), new Entry("WEB-INF/classes/application.properties", true, "spring."),
                new Entry("conf/tomcat-users.xml", true, "<tomcat-users"), new Entry("conf/server.xml", true, "<Server"),
                new Entry("jmx-console/", true, "JMX"), new Entry("web-console/", true, "Console"), new Entry("invoker/JMXInvokerServlet", true),
                new Entry("jolokia/list", true, "\"value\""), new Entry("axis2/axis2-admin/", true, "Axis2"), new Entry("status?full=true", true, "Server Status")));
        LISTS.put("php", List.of(
                new Entry("phpinfo.php", true, "PHP Version"), new Entry("info.php", true, "PHP Version"),
                new Entry("composer.json", true, "\"require\""), new Entry("composer.lock", true, "\"packages\""),
                new Entry("config.php.bak", true, "<?php"), new Entry("index.php.bak", true, "<?php"),
                new Entry(".user.ini", true), new Entry("php.ini", true, "[PHP]"), new Entry("phpinfo", true, "PHP Version"),
                new Entry("test.php", true, "PHP"), new Entry("wp-config.php~", true, "DB_PASSWORD"), new Entry("config.php~", true, "<?php"),
                new Entry(".php_cs.cache", true), new Entry("vendor/composer/installed.json", true, "\"packages\"", "\"name\"")));
        LISTS.put("laravel", List.of(
                new Entry(".env", true, "APP_KEY"), new Entry("storage/logs/laravel.log", true, ".ERROR"),
                new Entry("_ignition/health-check", true, "can_execute_commands"), new Entry("telescope", true, "Telescope"),
                new Entry("horizon", true, "Horizon"), new Entry("_debugbar/open", true, "\"data\""), new Entry("artisan", true, "Artisan"),
                new Entry("storage/logs/", true), new Entry(".env.example", false, "APP_KEY"), new Entry("public/storage/", false),
                new Entry("api/documentation", false, "swagger"), new Entry("log-viewer", true, "Log Viewer")));
        LISTS.put("nginx", List.of(
                new Entry("nginx_status", true, "Active connections"), new Entry("nginx.conf", true, "worker_processes"),
                new Entry(".htpasswd", true, ":"), new Entry("static../", true), new Entry("assets../", true),
                new Entry("images../", true), new Entry("media../", true), new Entry("files../", true), new Entry("basic_status", true, "Active connections"),
                new Entry("status", false, "Active connections"), new Entry("api/../", false), new Entry("%2e%2e/", false)));
        LISTS.put("apache", List.of(
                new Entry("server-info", true, "Server Information"), new Entry(".htaccess", true, "Rewrite", "Deny", "Require"),
                new Entry(".htpasswd", true, ":")));
        LISTS.put("aspnet", List.of(
                new Entry("web.config", true, "<configuration"), new Entry("Web.config.bak", true, "<configuration"),
                new Entry("trace.axd", true, "Application Trace"), new Entry("elmah.axd", true, "Error Log"),
                new Entry("appsettings.Development.json", true, "ConnectionStrings"), new Entry("appsettings.Production.json", true, "ConnectionStrings"),
                new Entry("bin/", true), new Entry("_vti_bin/", true), new Entry("glimpse.axd", true, "Glimpse")));
        LISTS.put("node", List.of(
                new Entry("package.json", true, "\"dependencies\""), new Entry("package-lock.json", true, "\"lockfileVersion\""),
                new Entry(".npmrc", true, "registry", "_authToken"), new Entry("server.js", true, "require("), new Entry("app.js", true, "require("),
                new Entry("yarn.lock", true, "resolved"), new Entry("ecosystem.config.js", true, "apps"), new Entry(".env.development", true, "="),
                new Entry("node_modules/", true), new Entry("debug/pprof/", true, "profile")));
        LISTS.put("next", List.of(new Entry("next.config.js", true, "module.exports"), new Entry("_next/static/", false)));
        LISTS.put("django", List.of(new Entry("admin/", false, "Django"), new Entry("__debug__/", true, "djdt")));
        LISTS.put("rails", List.of(new Entry("rails/info/properties", true, "Rails version"), new Entry("rails/info/routes", true, "Routes"),
                new Entry("config/database.yml", true, "adapter:")));
        LISTS.put("wordpress", List.of(new Entry("wp-config.php.bak", true, "DB_PASSWORD"), new Entry("wp-json/wp/v2/users", true, "\"slug\""),
                new Entry("xmlrpc.php", true, "XML-RPC"), new Entry("wp-login.php", false, "wp-login")));
    }

    static final java.util.regex.Pattern BIG = java.util.regex.Pattern.compile("(?i).*(heapdump|\\.zip|\\.tar|\\.gz|\\.log|threaddump|dump|backup.*)$");

    /** Prefijos a probar: raíz y primeros segmentos de la ruta (sin el último, que es el recurso). */
    public static List<String> prefixes(String fullPath, int depth) {
        String path = fullPath;
        int q = path.indexOf('?');
        if (q >= 0) path = path.substring(0, q);
        List<String> out = new ArrayList<>();
        out.add("/");
        String[] seg = path.split("/");
        StringBuilder cur = new StringBuilder("/");
        int added = 0;
        for (int i = 1; i < seg.length - 1 && added < depth; i++) {
            if (seg[i].isEmpty() || seg[i].matches("\\d+") || seg[i].contains(".")) break;
            cur.append(seg[i]).append('/');
            out.add(cur.toString());
            added++;
        }
        return out;
    }

    /** Listas a usar según la tecnología detectada. Sin detección: genérica + Spring (lo más común en micros bancarios). */
    public static List<String> listsFor(Set<String> techs) {
        LinkedHashSet<String> l = new LinkedHashSet<>();
        l.add("generic");
        for (String t : techs) {
            switch (t) {
                case "spring" -> l.add("spring");
                case "java", "tomcat" -> { l.add("spring"); l.add("tomcat"); }
                case "laravel" -> { l.add("php"); l.add("laravel"); }
                default -> { if (LISTS.containsKey(t)) l.add(t); }
            }
        }
        if (l.size() == 1) l.add("spring");
        return new ArrayList<>(l);
    }

    /** Request "no encontrado" para calibrar cada prefijo. */
    public static HttpRequest soft404Request(HttpRequest base, String prefix) {
        return discoveryRequest(base, prefix + "appsec-sweep-" + UUID.randomUUID().toString().substring(0, 8));
    }

    static HttpRequest discoveryRequest(HttpRequest base, String path) {
        return base.withMethod("GET").withPath(path).withBody("").withRemovedHeader("Content-Type");
    }

    public static void generate(Context c, Map<String, Classifier.Baseline> soft404ByPrefix, List<TestCase> out) {
        if (!c.on(Profile.M_DISCOVERY)) return;
        String host = c.base.httpService().host();
        Set<String> seen = new HashSet<>();
        for (Map.Entry<String, Classifier.Baseline> pe : soft404ByPrefix.entrySet()) {
            String prefix = pe.getKey();
            List<Entry> entries = new ArrayList<>();
            for (String list : listsFor(c.technologies)) entries.addAll(LISTS.getOrDefault(list, List.of()));
            for (Map.Entry<String, List<String>> extra : c.profile.extraWordlists.entrySet())
                if (extra.getKey().equals("todas") || c.technologies.contains(extra.getKey()) || extra.getKey().equals("generic"))
                    for (String p : extra.getValue()) entries.add(new Entry(p.startsWith("/") ? p.substring(1) : p, true));
            for (Entry e : entries) {
                String path = prefix + e.path();
                if (!seen.add(path)) continue;
                HttpRequest req = discoveryRequest(c.base, path);
                // Evita descargar a memoria archivos enormes (heapdump, respaldos): solo los primeros bytes
                if (BIG.matcher(e.path()).matches()) req = req.withHeader("Range", "bytes=0-4095");
                TestCase t = new TestCase(Profile.M_DISCOVERY, "PATH", prefix, e.path(), req, Expect.NOT_EXPOSED,
                        e.sensitive() ? "Recurso sensible" : "Recurso informativo");
                t.markers = List.of(e.markers());
                t.sensitive = e.sensitive();
                t.soft404 = pe.getValue();
                t.endpointOverride = "GET " + host + prefix + "*";
                t.wireOverride = c.transport.withEnvHeaders(req);
                out.add(t);
            }
        }
    }
}
