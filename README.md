# AppSec Sweep 0.5 — extensión de Burp Suite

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

## 1. Compilar y cargar
```bash
./gradlew jar                       # resultado: build/libs/appsec-sweep-0.5.1.jar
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
   - **Análisis por tipo**: árbol Tarjeta → Corrida → Endpoint → Tipo de prueba → Respuesta. Las pruebas del mismo tipo que recibieron
     la misma respuesta (status + cuerpo normalizado + resultado) forman un grupo, con su detalle redactado (sección 2c).
   - **Resultados**: tabla ordenada por tarjeta → corrida → endpoint → tipo → parámetro, con filtros y visor Request · Response ·
     Texto plano (cifrado) · Detalle. **Doble clic** abre la ventana de evidencia (sección 2d).
   - **Tarjetas e historial**: árbol Tarjeta/HU → endpoints con conteos. Crear, renombrar, mover endpoints entre tarjetas,
     alias de endpoints, eliminar selección, **eliminar corrida…** (un escaneo concreto) o **borrar todo el historial**.
   - **Flujos**: secuencias de pasos con variables para verificar una hipótesis (sección 8).
   - En el encabezado: **Tarjeta / HU activa** (filtra Resumen, Resultados, contadores y exportaciones) y
     **Enmascarar secretos al copiar/exportar** (activado por defecto).

   - **Cifrado**: perfiles de cifrado por ambiente (híbrido x-key/x-iv o JWE), con carga de llaves y botón *Probar cifrado* (sección 4b).

## 2b. Historial y tarjetas
Cada prueba se guarda automáticamente en un **historial local cifrado**, fuera del proyecto de Burp:
`~/.appsec-sweep` (Windows: `C:\Users\<usuario>\.appsec-sweep`). Sobrevive a cerrar Burp, cerrar sesión, cambiar de proyecto o usar
proyectos temporales (Burp Community). Cada registro va cifrado con AES-256-GCM; la llave aleatoria está en `.key` dentro de esa carpeta.
Si el proyecto de Burp tenía historial de la v0.3, se importa automáticamente la primera vez. Al cargar la extensión, el historial vuelve
con sus tarjetas, alias y perfiles de cifrado. Cada resultado pertenece a una tarjeta/HU:
se asigna en el diálogo y se puede cambiar después (clic derecho en Resultados → *Mover a tarjeta / HU…* o *Mover el endpoint completo…*,
o desde la pestaña Tarjetas e historial). El título del PNG del resumen es, por defecto, el nombre de la tarjeta activa.

## 2c. Clasificación por tipo de prueba y respuesta
En una corrida de 1.000 requests no se revisan 1.000 filas: la pestaña **Análisis por tipo** agrupa por endpoint y tipo de prueba todas
las pruebas que obtuvieron la misma respuesta. Para cada grupo se genera un detalle predeterminado según el tipo de validación:

- **Descripción de la prueba** y **tipo de validación** (con referencias OWASP API 2023 / Top 10 2025 / WSTG / ASVS).
- **Qué se probó**: todos los caracteres o payloads del grupo, por parámetro (ej. *monto: valor base «150.75» + ' " ` < > ; …*).
- **Respuesta obtenida**: status, tamaño y cuerpo, y en cuántas pruebas se repitió.
- **Por qué no fue vulnerable** (Control OK) o **por qué sí es / podría ser vulnerable** (Falla / Revisar), más el riesgo residual.
- **Impacto** y **recomendación**.

Al seleccionar un tipo de prueba se ve el resumen de todos sus grupos y la conclusión. **Copiar detalle (Markdown)** y
**Exportar informe…** generan el texto para Confluence o el informe, del grupo, del tipo, del endpoint, de la corrida o de toda la tarjeta.

## 2d. Ventana de evidencia y Burp2Confluence
Doble clic en una prueba (en Resultados o en Análisis por tipo) abre una ventana con **request y response lado a lado** (editores de Burp)
y los datos de la prueba arriba: resultado, tipo, parámetro, payload, endpoint, tarjeta, corrida, status y motivo.
Botones: Anterior/Siguiente (Alt+← / Alt+→), **Enviar a Burp2Confluence**, Enviar a Repeater, **Copiar imagen** (pegar con Ctrl+V),
Guardar PNG, Copiar texto, Vertical/Horizontal y *Ver texto plano (cifrado)* para gatekeepers.

**Enviar a Burp2Confluence** (también con clic derecho en cualquier prueba): Burp no permite que una extensión ejecute el menú de otra,
así que AppSec Sweep deja cada evidencia en el **Organizer** con request, response y una nota con la validación del diccionario.
Desde ahí: seleccionar → clic derecho → **Extensions → Burp2Confluence**, igual que en Repeater pero con la response incluida.
No requiere cambios en Burp2Confluence. *(Opcional: si algún día Burp2Confluence registra en la JVM
`System.getProperties().put("burp2confluence.ingest", consumer)` con un `java.util.function.Consumer<Map<String,Object>>`,
AppSec Sweep le enviará directo `request`, `response` (bytes), `host`, `port`, `secure`, `validation`, `verdict`, `title`, `note` y `card`.)*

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

## 4b. Cifrado híbrido (x-key / x-iv) — pestaña Cifrado
Para gatekeepers que cifran cada request con una llave AES y un IV nuevos:

| Opción | Valores |
| --- | --- |
| Cifrado simétrico | AES/GCM/NoPadding, AES/CBC/PKCS5Padding, AES/CTR/NoPadding (y ECB solo para compatibilidad) |
| Llave AES / IV / tag GCM | 128-192-256 bits / 12 o 16 bytes / 96-128 bits |
| Cifrado de la llave (RSA) | RSA-OAEP-256, RSA-OAEP (SHA-1), RSA-OAEP-256 con MGF1-SHA1, RSA PKCS#1 v1.5 |
| Codificación | Base64, Base64URL, Hex |
| Nombres y ubicación | `x-key` / `x-iv` (configurables) en cabeceras o en parámetros de query; IV en claro o cifrado con RSA |
| Texto cifrado en | body completo, campo JSON (admite `a.b`), parámetro de query o parámetro form |
| Respuesta | misma llave/IV del request, x-key/x-iv propios de la respuesta (llave privada del cliente) o sin cifrar |
| Llaves | pública del gatekeeper (obligatoria), privada del cliente, privada del gatekeeper de QA (opcional, descifra capturas) |

Por cada prueba se genera una llave e IV nuevos, se cifra el texto plano, se arma x-key/x-iv y se coloca el texto cifrado donde corresponde:
no hay que cifrar nada a mano. Si la llave privada del gatekeeper de QA no está disponible, al iniciar la corrida se pide el texto plano.
El texto plano siempre se edita como cuerpo (aunque en el cable viaje en un parámetro), así los marcadores §…§ y el fuzzing JSON funcionan igual.
**Probar cifrado** hace una ida y vuelta y verifica si la llave privada cargada corresponde a la pública.
Pruebas propias del gatekeeper híbrido: sin cifrar, sin x-key / x-iv, vacíos, no decodificables, intercambiados, x-key de otra sesión,
IV y texto cifrado alterados, cifrado truncado, IV de longitud incorrecta, x-key con otra llave pública o con PKCS#1 v1.5, y replay.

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
core/   Profile, Environment, Transport (cifrado JWE/híbrido en el cable), Engine, Classifier, TestCase, Result,
        Analysis (agrupación por tipo y respuesta), Narratives (mensajes por tipo de validación), SmugglingProbe, RateLimitProbe
crypto/ Jwe, Hybrid (AES + RSA, x-key / x-iv), Pem
modules/ Payloads (diccionarios), HybridTests, InputMutators, Boundary, Injections, PathTraversal, ParamPollution, RequestMutators,
        EncodedIds, Markers, WebChecks, JweTests, TechFingerprint, Discovery
ui/     MainTab, AnalysisPanel, ResultsPanel, MessageWindow (evidencia), CryptoPanel, SummaryPanel + SummaryPainter,
        HistoryPanel, History (historial local cifrado), ResultStore,
        ConfigDialog, GroupDialogs, ToolActions, JweViewer
util/   Json, Redactor
```

## 4c. Captura de evidencia (v0.4.2)
En la ventana de evidencia (doble clic en un resultado), **Copiar captura** y **Guardar PNG** capturan esa ventana tal como se ve
(encabezado de la prueba + request | response en los editores de Burp), sin la ventana de atrás ni la barra de botones.
**Copiar** no muestra diálogo: el botón indica "✔ Copiada" un momento y la imagen queda en el portapapeles (Ctrl+V).
También en clic derecho → *Copiar captura con recuadros (evidencia)*.
Con la casilla **Recuadros** (marcada por defecto) se dibujan sobre la captura:
- **Azul**: dónde se colocó el payload en el request (diferencia contra la línea base); además Burp lo resalta con su búsqueda.
  Si la prueba elimina una cabecera, la etiqueta lo indica (✂).
- **Color del resultado**: código HTTP y la parte de la respuesta del servidor que sostiene el veredicto (indicador, error,
  valor reflejado, cabecera, mensaje de rechazo).
- Las etiquetas se ubican en zonas vacías, con línea guía al recuadro. La imagen se genera en memoria; nada sale de la máquina.

## 4d. "Qué se probó" en el informe exportado (v0.4.2)
Cada detalle indica el **endpoint**, los **parámetros inyectados** agrupados por ubicación (Body, Request parameters (query),
Cabeceras, Cookies, Ruta…) y solo los **10 payloads más relevantes** (metacaracteres, palabras clave de inyección y casos
límite; sean o no explotables) en lugar de la lista completa. Ejemplo:

> Se enviaron 114 variante(s) sobre 1 endpoint (POST api-qa…/api/v1/pagos), inyectando en 7 parámetro(s) — Body: monto,
> referencia, cuentaDestino… · Request parameters (query): origen, canal. Payloads más relevantes (10 de 65 distintos): `'` `<` `../` …

## 4e. Esquema del gatekeeper: x-key / x-iv + JWE dir/A256GCM (v0.5)
Pestaña **Cifrado** → esquema híbrido → **Contenido cifrado = JWE_DIR**:
1. Por request se generan una llave AES-256 y un IV de **12 bytes**.
2. El contenido (`data`, el body o cada parámetro) es un JWE compacto con header **`{"alg":"dir","enc":"A256GCM"}`**,
   la llave AES como CEK, **el mismo IV que viaja en `x-iv`** y tag de **128 bits** (AAD = protected header).
3. `x-key` = **RSA-OAEP-256** (`RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, MGF1 SHA-256) de la llave AES. Ya no se usan
   OAEP con SHA-1 ni PKCS#1 v1.5 (ni al cifrar ni al descifrar).
4. **Llave AES dentro de x-key**: `BINARY` (32 bytes) o `BASE64` (su texto Base64). Al descifrar se detectan ambos casos.
5. `x-key`, `x-iv` y las partes del JWE se leen en **Base64URL o Base64** (con o sin relleno) de forma nativa.
6. Al descifrar se valida: header `alg=dir` y `enc=A256GCM`, IV de 12 bytes, tag de 128 bits y que **el IV del JWE coincida
   con `x-iv`** (si no coincide se advierte en el log).
7. **Respuesta SAME_KEY**: se descifra con la misma llave e IV del request (mismos `x-key`/`x-iv`).
8. **x-key / x-iv de cada request** (v0.5.1):
   - **ALEATORIA**: llave AES e IV nuevos en cada prueba (x-key/x-iv variables).
   - **CAPTURADA**: se reenvían en todas las pruebas los **mismos `x-key`/`x-iv` del request capturado (línea base)** y
     el body (`"data"` o los parámetros) se cifra con la llave AES que va dentro de ese `x-key` y con ese IV.
     La llave se obtiene descifrando `x-key` con la **privada del gatekeeper (QA)**; si no está cargada, al iniciar la corrida
     se pide la **llave AES** de ese request (Base64/Base64URL; no se guarda). Si se cancela, se usan aleatorios.
   - Se define en el perfil (pestaña Cifrado → "x-key / x-iv de cada request", o `"sesion": "CAPTURADA"` en el JSON) y se
     puede forzar en cada corrida desde el diálogo de validaciones (**x-key / x-iv**: según el perfil, aleatorios o los del
     request capturado). También aplica a los flujos de la corrida, a las pruebas del gatekeeper (su base usa los capturados)
     y a Repeater (al editar el texto plano en la pestaña 🔓 se conservan los `x-key`/`x-iv` del request).

**Log del proceso criptográfico** (Extensions → AppSec Sweep → Output y pestaña 🔓): `protected header:`, `iv:`,
`ciphertext:`, `tag:`, envoltura RSA, formato de la llave y cada validación. La llave AES nunca se escribe: solo su
longitud y huella SHA-256 (para compararla con la del backend). Se desactiva en la pestaña Cifrado.

**Encrypt Query Param as JWE** (`Texto cifrado en = PARAMS_JWE`): cada parámetro elegido se cifra como JWE por separado
(mismo esquema y mismo IV de `x-iv`). **Parámetros JWE en**: `QUERY` (GET), `BODY` (POST: form o JSON) o `BOTH`.
**Parámetros a cifrar**: lista separada por comas, o vacío para usar los que vengan como JWE en el request capturado
(identificación automática de campos) o, si no hay, todos los del alcance. En las corridas los parámetros se fuzzean en
claro y se cifran al enviar; las respuestas con campos JWE se descifran campo por campo.

**Generador por línea de comandos** (sin Burp):
```bash
java -cp appsec-sweep-0.5.1.jar com.blackcore.appsecsweep.cli.JweTool -key KEY -aes-payload payload.json
```
```bash
java -cp appsec-sweep-0.5.1.jar com.blackcore.appsecsweep.cli.JweTool -key KEY -iv IV -aes-payload payload.json -rsa-pub gatekeeper.pem
```
```bash
java -cp appsec-sweep-0.5.1.jar com.blackcore.appsecsweep.cli.JweTool -x-key X_KEY -x-iv X_IV -rsa-priv privada.pem -decrypt JWE
```
`KEY`/`IV` en Base64 o Base64URL. Sin `-iv` se genera uno; el IV pasado es el que queda dentro del JWE y en `x-iv`.
`-key-format base64` cifra con RSA el texto Base64 de la llave en vez de los 32 bytes.

## 4f. Descifrado automático en Burp (v0.5)
En Proxy, Repeater, Logger e historial aparece la pestaña **AppSec Sweep 🔓** en el request y en la response cuando el host
coincide con un perfil de cifrado y el mensaje viene cifrado: lee `x-key`/`x-iv`, descifra RSA → llave AES, luego AES-GCM
(JWE) sobre `data` o los parámetros, y la respuesta con la misma llave/IV. Debajo, el log del proceso.
- Tráfico de la app real: requiere la **privada del gatekeeper (QA)** en el perfil (la `x-key` va cifrada con su pública).
- En **Repeater** el texto plano es editable: al volver a la pestaña Raw, el request sale **recifrado** con llave e IV nuevos
  y su respuesta se descifra con esa sesión (no hace falta la llave privada del gatekeeper).
- **Cifrado al vuelo**: escribe el request en claro en Repeater y agrega `X-ASW-Cifrar: 1` (o el nombre del perfil); la
  extensión lo cifra justo antes de enviarlo y quita la cabecera.

## 8. Flujos (v0.5)
Inspirado en los flujos de n8n / Postman y en las secuencias de Stepper (solo los conceptos; el código es propio).
Un **flujo** es una secuencia de pasos que comparten variables para verificar una hipótesis siguiendo el comportamiento
del backend hasta llegar (o no) a una respuesta vulnerable.
- **Generar**: clic derecho en un request → **AppSec Sweep → Generar flujos**: crea los **1 a 3 más relevantes** según el
  request (si viene cifrado se descifra primero):
  - **Gatekeeper: replay e integridad** (perfil de cifrado): línea base, replay exacto, tag del JWE alterado, IV del JWE
    distinto de `x-iv`, `x-iv` alterado, sin `x-key`.
  - **IDOR / BOLA** (IDs en ruta, query, form o JSON): línea base, otro ID, otro ID sin credenciales.
  - **Autenticación y sesión** (Authorization/Cookie): sin credenciales, firma del token alterada, JWT `alg=none`.
  - **Regla de negocio** (montos): monto negativo, cero y con 3 decimales.
  - **Confirmación de inyección SQL** (texto): comilla simple → dos comillas (solo si la primera cambió la respuesta) →
    concatenación `'||'` (solo si la anterior se recuperó). No disruptivo: sin sleep, sin OR 1=1 ni sentencias que escriban.
- **Corridas**: el tipo de prueba **Flujos** (activado por defecto) genera y ejecuta esos flujos para cada endpoint; sus pasos
  con condiciones aparecen en Resumen / Análisis / Resultados como cualquier otra prueba, y los flujos quedan en la pestaña.
- **Editar y ejecutar** (pestaña Flujos): variables iniciales; por paso, plantilla del request **en texto plano**
  (se cifra con el perfil del ambiente), **extraer variables** (regex con grupo 1, `$.json.path`, cabecera, status, largo),
  **condiciones** con veredicto (`STATUS_IN`, `ACCEPTED`, `REJECTED`, `BODY_MATCH`, `BODY_NOT_MATCH`, `ACCEPTED_SAME_AS N`,
  `ACCEPTED_DIFFERENT_FROM N`, `STATUS_SAME_AS N`, `STATUS_DIFFERENT_FROM N`), **solo si…** (condición sobre el paso
  anterior) y **reusar el cable de un paso** con alteración (replay, tag, IV, sin x-key). Variables: `{{nombre}}` o
  `$VAR:nombre$`; tras cada paso N: `{{pasoN.status}}`, `{{pasoN.length}}`, `{{pasoN.body}}`.
  Botones: Ejecutar flujo, Ejecutar hasta el paso seleccionado, Agregar resultado al análisis, Paso a Repeater,
  Importar/Exportar JSON. Los flujos se guardan cifrados en el historial local (`flows.aswf`).
- **Desde Repeater** (como `X-Stepper-Execute-Before`): agrega `X-ASW-Flujo: nombre del flujo`; antes de enviar se ejecuta
  el flujo y se reemplazan `{{variables}}` / `$VAR:variable$` del request con los valores obtenidos (p. ej. un token
  renovado). Combinable con `X-ASW-Cifrar: 1` (primero el flujo, luego el cifrado).

## 2e. Limpiar ruido: eliminar tarjetas y corridas (v0.5)
- **Análisis por tipo**: clic derecho en el árbol → eliminar la tarjeta, la corrida o el endpoint de esa corrida (también botón
  **Eliminar…** o tecla Supr). Casilla **Solo la última corrida de cada tarjeta** para ocultar escaneos anteriores.
- **Tarjetas e historial**: **Eliminar corrida…** lista las corridas de la tarjeta (fecha y número de pruebas) para borrar una o varias.
- Al recargar la extensión, los árboles se arman cuando la pestaña se muestra y con una raíz nueva: se corrige el desorden de
  filas que obligaba a hacer clic en cada prueba.
