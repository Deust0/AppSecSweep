# AppSec Sweep 0.3 — extensión de Burp Suite

Pruebas iniciales automatizadas para tarjetas de seguridad sobre **APIs vía APIM, micros directos o en dominios,
gatekeepers con JWE (internos, URL pública de testing o detrás de APIM) y aplicaciones web**.
Cada prueba sale como evidencia: también lo que **sí** está controlado.

| Color | Resultado | Significado |
|---|---|---|
| Rojo | ✖ Falla | Aceptó algo que debía rechazar, error 5xx, fuga de información, CORS inseguro, recurso sensible expuesto |
| Amarillo | ⚠ Revisar | Comportamiento distinto sin conclusión automática (validar a mano) |
| Verde | ✔ Control OK | El control funcionó → **evidencia de validación** |
| Gris | ℹ Info | Igual a la línea base / informativo |
| Naranja | Error de envío | Sin respuesta, fuera de scope o error de cifrado |

> Usar solo en ambientes autorizados. Por defecto solo prueba requests **dentro del scope de Burp**.
> PUT/PATCH/DELETE reales no se envían.

## 1. Obtener el jar

**Opción A — descargar la última versión compilada:**
ve a [Releases](https://github.com/Deust0/AppSecSweep/releases) y descarga el `.jar` adjunto a la última versión.

**Opción B — compilar desde el código:**
```bash
./gradlew jar                       # resultado: build/libs/appsec-sweep-0.3.0.jar
```

Burp → Extensions → Installed → Add → Java → selecciona el jar. Si ya tenías una versión anterior, quítala primero.

## 2. Uso
1. Agrega el host al **Target → Scope**.
2. Clic derecho sobre uno o varios requests (Proxy, Repeater, Logger, Site map) → **AppSec Sweep → Ejecutar validaciones**.
3. En el diálogo: **tarjeta / HU** (existente o nueva), perfil JSON (opcional), **tipo de objetivo** (Automático / APIM / Micro / Web),
   **ambiente o gatekeeper**, tipos de prueba, velocidad, opciones de smuggling / rate limit y sesión B.
4. Pestaña **AppSec Sweep**:
   - **Resumen por endpoint**: matriz endpoint × tipo de prueba. Color = resultado más grave; números = pruebas por resultado;
     abajo, cuántos endpoints se probaron con cada tipo. **Copiar imagen** (pegar con Ctrl+V en el informe) o **Guardar PNG**.
     Clic en un endpoint → abre sus pruebas en Resultados.
   - **Resultados**: tabla con colores, filtros por resultado/tipo/texto y visor Request · Response · Texto plano (JWE) · Detalle.
   - **Tarjetas e historial**: árbol Tarjeta/HU → endpoints con conteos. Crear, renombrar, mover endpoints entre tarjetas,
     alias de endpoints, eliminar selección o **borrar todo el historial**.
   - En el encabezado: **Tarjeta / HU activa** (filtra Resumen, Resultados, contadores y exportaciones) y
     **Enmascarar secretos al copiar/exportar** (activado por defecto).

## 2b. Historial y tarjetas
Cada prueba se guarda automáticamente en el **archivo del proyecto de Burp** (local; en un proyecto temporal vive solo en memoria).
Al reabrir el proyecto, el historial se carga con sus tarjetas y alias. Cada resultado pertenece a una tarjeta/HU:
se asigna en el diálogo y se puede cambiar después (clic derecho en Resultados → *Mover a tarjeta / HU…* o *Mover el endpoint completo…*,
o desde la pestaña Tarjetas e historial). El título del PNG del resumen es, por defecto, el nombre de la tarjeta activa.

## 3. Puntos de inserción (marcadores)
Por defecto se prueban todos los parámetros (JSON, query, form, cookies). Para limitarlo:
- Encierra los valores con **§valor§** (como en Intruder) en la URL, una cabecera o el cuerpo, o
- **Selecciona el texto** en el editor del request y haz clic derecho → AppSec Sweep.

Con marcadores, el fuzzing de valores (caracteres, tipos e IDs codificados) se hace **solo** en esos puntos.
El payload se codifica según el contexto: URL-encode en query/form, escape JSON dentro de comillas, token crudo en valores
JSON sin comillas (null, [], {}, números) y sin saltos de línea en cabeceras.

## 4. Gatekeeper JWE
Configura un ambiente con `jwe` en el perfil (ver `perfil-ejemplo.json`):
- `llavePublica`: llave pública **del gatekeeper** (PEM `PUBLIC KEY`, `RSA PUBLIC KEY` o certificado) → cifra los requests.
- `llavePrivada`: llave privada **del cliente** en ese ambiente (PEM PKCS#8 o PKCS#1, sin contraseña) → descifra las respuestas.
- `alg`: RSA-OAEP-256 · RSA-OAEP · RSA1_5 · dir (`secretoCompartidoBase64`). `enc`: A128/192/256GCM · A128CBC-HS256 · A192CBC-HS384 · A256CBC-HS512.
- `formato`: `RAW` (el cuerpo es el JWE) o `JSON` con `campo` (admite rutas anidadas, ej. `payload.data`; se conservan los demás campos del envoltorio).
- La respuesta se descifra sola si trae un JWE (crudo o en **cualquier** campo del JSON).

Flujo: la extensión descifra el request capturado (si la llave lo permite) o te pide el **texto plano**; todas las pruebas se
hacen sobre el texto plano y se **cifran en cada envío**. La pestaña "Texto plano (JWE)" muestra lo enviado y lo recibido.
Pruebas propias del gatekeeper: texto plano sin cifrar, ciphertext/tag/encabezado alterados, `alg: none`, llave incorrecta,
alg/enc no configurados (downgrade a RSA1_5), `kid` manipulado, JWE truncado/vacío y reenvío (replay).
Herramienta manual: clic derecho → AppSec Sweep → **Ver JWE en texto plano / recifrar a Repeater**.

## 5. Tipos de prueba
| Tipo | Qué hace | Referencia |
|---|---|---|
| Caracteres | 40 caracteres uno a uno + vacío + 5000 caracteres; sondas de reflejo en web | API8:2023, A05:2025, WSTG-INPV |
| Cabeceras | Eliminar, vaciar, alterar, duplicar x-*/Authorization; cruce de canal; IP/Host falsos | API2/API8:2023, WSTG-ATHN |
| Cookies | Eliminar/alterar/truncar la cookie de sesión (debe rechazar o redirigir al login) | A07:2025, WSTG-SESS |
| Tipos | null, arreglo, objeto, booleano, 0, -1, número enorme, desborde, número↔texto | API8:2023, A08:2025 |
| Valores límite | Números (negativos, cero, int32/int64 ±1, científica, NaN), fechas inválidas, correos, literales; **montos negativos/cero** se marcan para revisar | API6:2023, WSTG-BUSL |
| Inyecciones | SSTI/EL (12 motores), SQL por error, NoSQL, comandos (aritmética, sin sleep), LDAP, XPath, CRLF, cadena de formato, redirección abierta, SSRF local, XXE con entidad interna, prototype pollution | A05:2025, API8/API7:2023, WSTG-INPV |
| Path traversal | `../` (3/6/10 niveles), `..\`, `%2e%2e%2f`, doble codificación, `..%2f`, `..%5c`, `....//`, UTF-8 overlong, `..;/` (Tomcat), byte nulo + extensión, rutas absolutas, `file://`; en parámetros tipo archivo, JSON, marcadores y en la **ruta** (recursos estáticos y bypass de normalización `..;/`, `%2e%2e;/`, off-by-slash de Nginx) | A01:2025, WSTG-ATHZ-01 |
| Asig. masiva | Campos/parámetros extra en JSON (raíz y objetos anidados), query (GET) y form (POST) | API3:2023 |
| Param. pollution | Parámetro duplicado al inicio/final, notación `[]`, `%26` codificado, lista con comas; clave JSON duplicada y escalar→arreglo | WSTG-INPV-04 |
| Estructura | JSON truncado, raíz arreglo, anidamiento x2000, cuerpo vacío, Content-Type distinto | API4/API8:2023 |
| Métodos | TRACE, OPTIONS, HEAD, GET/POST no definidos, X-HTTP-Method-Override | API8:2023, WSTG-CONF-06 |
| Autorización | Mismo request con la sesión B | API1/API5:2023, WSTG-ATHZ |
| IDs ruta | IDs numéricos/UUID de la ruta ±1, 0 | API1:2023 |
| IDs codificados | Detecta Base64/Base64URL/hex/GID (ej. `gid://app/Modelo/123`), altera el número y recodifica con el mismo formato | API1:2023, A01:2025 |
| Seguridad web | HSTS, CSP, clickjacking, nosniff, Referrer-Policy, Cache-Control, versión del servidor, flags de cookies; CORS con orígenes no confiables | A02:2025, API8:2023 |
| Gatekeeper JWE | Ver sección 4 | A04:2025, API8:2023 |
| Smuggling | Técnica por tiempos sobre HTTP/1.1: CL.TE y TE.CL con 9 variantes de Transfer-Encoding (espacios, tabulación, xchunked, mayúsculas, listas, duplicado, obs-fold, LF). Secuencial, con confirmación 2/2 y request de control; si hay CL.TE no envía TE.CL. No cubre H2.CL/H2.TE | WSTG-INPV-15 |
| Rate limit | Ráfaga acotada (5–200, concurrencia 1–5) que se detiene en la primera limitación; mide 429/503 + Retry-After, cabeceras RateLimit/X-RateLimit (incluye contador que no baja) y evasión con X-Forwarded-For, X-Real-IP, X-Client-IP, True-Client-IP, Forwarded, x-device-ip… con request de control. Solo GET/HEAD/OPTIONS salvo autorización | API4:2023, WSTG-BUSL-05 |
| Directorios | Identifica la tecnología (Spring Boot, Tomcat, PHP, Laravel, Nginx, Apache, ASP.NET, Node, Next, Django, Rails, WordPress…) y prueba ~300 rutas sensibles (actuator completo, .git, .env*, respaldos SQL/ZIP, swagger/openapi, consolas de administración, jolokia, eureka…) en la raíz y en los prefijos del servicio, comparando contra la respuesta "no encontrado" | API9:2023, A02:2025, WSTG-CONF-04/05 |

## 5b. Diccionarios propios y secretos en el perfil
- `payloadsExtra.caracteres`: caracteres adicionales para el fuzzing uno a uno.
- `payloadsExtra.inyecciones`: `{categoria, payload, indicadores[]}`; si un indicador aparece en la respuesta → Falla.
- `payloadsExtra.archivo`: archivo de texto (un payload por línea, relativo al perfil).
- Cualquier valor del perfil admite `${env:VARIABLE}` o `${file:ruta}` para no escribir llaves ni API keys en el archivo.
  El perfil de ejemplo usa estas referencias: define `ASW_QA_API_KEY` y ajusta las rutas antes de usarlo.

## 6. Enviar a otras herramientas y extensiones
Clic derecho en Resultados: Repeater, Intruder, Comparer, **Organizer (anotado)**, Site map, copiar evidencia, copiar como curl.
Burp solo muestra los menús de otras extensiones (Burp2Confluence, etc.) dentro de sus propias herramientas: envía al
**Organizer** y desde ahí usa clic derecho → Extensions.

## 6b. Seguridad
Todo queda en local: ver `SECURITY.md` (flujo de datos, revisión y correcciones).

## 7. Estructura del código
```
AppSecSweep.java          punto de entrada y menú contextual
core/   Profile, Environment, Transport (cifrado JWE en el cable), Engine, Classifier, TestCase, Result, SmugglingProbe, RateLimitProbe
crypto/ Jwe (RFC 7516 con JCA), Pem
modules/ Payloads (diccionarios), InputMutators, Boundary, Injections, PathTraversal, ParamPollution, RequestMutators,
        EncodedIds, Markers, WebChecks, JweTests, TechFingerprint, Discovery
ui/     MainTab, ResultsPanel, SummaryPanel + SummaryPainter, HistoryPanel, History (persistencia), ResultStore,
        ConfigDialog, GroupDialogs, ToolActions, JweViewer
util/   Json, Redactor
```
