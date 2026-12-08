# AppSec Sweep — contexto para Claude Code

Extensión de Burp Suite (Java 17, Montoya API) que automatiza las pruebas iniciales de las **tarjetas de seguridad de QA**
de un banco: APIs vía APIM, microservicios directos, gatekeepers con cifrado (JWE o híbrido x-key/x-iv) y aplicaciones web.
Autor/usuario: AppSec Engineer (pentester de APIs bancarias). Idioma de la UI, mensajes y documentación: **español**.

## Estado actual: v0.5.1
Compilada y probada SOLO contra stubs de la Montoya API (`dev/stubs`) en un entorno sin Burp. **Lo primero en esta sesión:
compilar con la Montoya API real (`./gradlew jar`), cargar el jar en Burp y corregir cualquier diferencia de firmas**
(`NoSuchMethodError`, `AbstractMethodError`). APIs de Montoya usadas que conviene verificar primero:
`HttpRequest.httpRequest(HttpService, ByteArray)`, `HttpResponse.httpResponse(ByteArray)`,
`HttpRequestResponse.httpRequestResponse(req, resp)`, `HttpService.httpService(host, port, secure)`,
`RequestOptions.requestOptions().withHttpMode(...).withResponseTimeout(...)`, `api.organizer().sendToOrganizer`,
`api.repeater().sendToRepeater(req, name)`, `MessageEditorHttpRequestResponse.selectionOffsets()`,
`Preferences.deleteString`, `PersistedObject.*` (solo para importar historial de la v0.3).

## Compilar, cargar, probar
- `./gradlew jar` → `build/libs/appsec-sweep-0.5.1.jar` → Burp: Extensions → Installed → Add → Java.
- Pruebas sin Burp (lógica, cifrado, clasificación, persistencia y vistas): compilar `src` + `dev/stubs` + `dev/tests` con `javac`
  (los stubs tienen *hooks* en `burp.api.montoya.testhooks.Hooks` para los métodos estáticos). `dev/tests` usa llaves de prueba en
  `/tmp/keys` (generarlas con openssl: `gk-*` = gatekeeper, `cli-*` = cliente). `dev/hybrid_server.py` y `dev/jwe_check.py`
  verifican el cifrado contra una implementación independiente (Python `cryptography`).
- `Shots*.java` renderiza la UI sin pantalla (`-Djava.awt.headless=true`) para el manual.
- Nunca probar contra sistemas de terceros: solo ambientes autorizados (QA/desarrollo). El scope de Burp se respeta por defecto.

## Arquitectura (paquete `com.blackcore.appsecsweep`)
- `AppSecSweep` — entrada; menú contextual "AppSec Sweep → Ejecutar validaciones / Ver mensaje cifrado en texto plano".
- `core/`
  - `Engine` — cola de corridas en serie: scope → ambiente/cifrado → texto plano → marcadores → línea base → tecnología
    → chequeos pasivos → generar pruebas → pool con límite de hilos/retardo → smuggling y rate limit (secuenciales) → métricas.
  - `Transport` — request lógico (texto plano SIEMPRE en el cuerpo) ↔ cable. JWE (RAW o campo JSON) e **híbrido**
    (`Hybrid.Session` por request; x-key/x-iv en cabeceras o query; cifrado en body, campo JSON, query o form; respuesta con
    misma llave o x-key/x-iv de la respuesta). `seal()` devuelve `Wire(request, session)`; `plainResponse(body, headers, session)`.
  - `Environment` (perfil de ambiente/cifrado, `fromMap` con `${env:}`/`${file:}`), `Profile` (módulos, contrato, opciones),
    `Classifier` (veredicto por prueba), `TestCase`, `Result`, `Analysis` (agrupa por tarjeta/corrida/endpoint/tipo/firma de
    respuesta), `Narratives` (plantillas por tipo: descripción, validación, referencias, impacto, recomendación, por qué no / sí),
    `SmugglingProbe`, `RateLimitProbe`.
- `crypto/` — `Jwe` (RFC 7516 con JCA), `Hybrid` (AES GCM/CBC/CTR + RSA OAEP-256/OAEP/PKCS1; Base64/URL/Hex), `Pem`.
- `modules/` — generadores de pruebas: `InputMutators`, `Boundary`, `Injections`, `PathTraversal`, `ParamPollution`,
  `RequestMutators`, `EncodedIds`, `Markers` (§…§ y selección), `WebChecks`, `JweTests`, `HybridTests`, `TechFingerprint`,
  `Discovery`, `Payloads` (diccionarios).
- `ui/` — `MainTab` (encabezado + pestañas), `SummaryPanel`/`SummaryPainter` (matriz exportable a PNG), `AnalysisPanel`
  (árbol Tarjeta→Corrida→Endpoint→Tipo→Respuesta + detalle redactado), `ResultsPanel` (tabla ordenada; doble clic),
  `MessageWindow` (request|response lado a lado, navegación, copiar imagen, Burp2Confluence), `HistoryPanel` (tarjetas),
  `CryptoPanel` (perfiles de cifrado), `ConfigDialog`, `ToolActions` (menú contextual), `History` (persistencia), `ResultStore`.
- `util/` — `Json` (parser propio con límite de profundidad 256), `Redactor` (enmascarado al copiar/exportar).

## Decisiones tomadas (no revertir sin consultar)
- **Presentación**: la del resumen por endpoint (v0.2) es la preferida del usuario; mantenerla y solo robustecer.
- **Persistencia**: historial local cifrado AES-256-GCM en `~/.appsec-sweep` (`runs/run-NNNNNN.aswl` una línea cifrada por
  prueba, `meta.aswm` con tarjetas, alias y perfiles de cifrado, llave en `.key`). Independiente del proyecto de Burp.
  "Borrar TODO" sobrescribe con ceros y elimina. Se importa el historial de la v0.3 (extensionData) una vez.
- **Burp2Confluence** (extensión de un compañero, no se modifica): Burp no deja invocar el menú de otra extensión, así que
  "Enviar a Burp2Confluence" deja request+response anotados en el **Organizer** (desde ahí: Extensions → Burp2Confluence).
  Puente opcional futuro: `System.getProperties().get("burp2confluence.ingest")` como `Consumer<Map<String,Object>>`.
- **Seguridad**: nada sale de Burp salvo los requests al objetivo; sin Collaborator ni telemetría; dominios canario `.invalid`;
  pruebas no disruptivas (sin sleep/JNDI/callbacks; smuggling solo por tiempos y sin TE.CL tras CL.TE; rate limit acotado y
  solo métodos idempotentes); sesión B solo en memoria; llaves: se guarda la ruta, nunca el contenido; ver `SECURITY.md`.
- Tarjetas/HU agrupan resultados; cada `Result` lleva `group`. Alias por endpoint.
- Sin dependencias externas en runtime (solo `compileOnly` Montoya): JSON y JWE propios.

## Pendientes / ideas
1. Verificar en Burp real todas las APIs listadas arriba y ajustar.
2. Capturas reales para el manual (Claude Doc "Manual de uso — AppSec Sweep 0.3", hay que actualizarlo a 0.4: pestañas
   Análisis por tipo, Cifrado, ventana de evidencia, persistencia local).
3. Validar el esquema híbrido contra el gatekeeper real de QA (nombres de cabeceras, ubicación del cifrado, modo de respuesta).
4. Posibles: firma (JWS) además del cifrado; H2.CL/H2.TE en smuggling; pruebas unitarias con JUnit sobre `dev/stubs`.

## Convenciones
- Código y comentarios en español; clases pequeñas por responsabilidad; nada de secretos ni datos de clientes en el código.
- Cada cambio: compilar, correr `dev/tests` relevantes y, si toca cifrado, `dev/hybrid_server.py`.

## v0.4.1 — Captura anotada (reemplazada en v0.4.2)
La v0.4.1 generaba una imagen sintética (`EvidenceImage`). Se conserva el release v0.4.1 en GitHub; no borrarlo.

## v0.4.2 — Captura real sobre Burp + "Qué se probó" resumido
- `ui/BurpCapture`: captura SOLO la ventana de evidencia (panel `capture`: encabezado + editores de Burp, con `printAll`),
  sin la ventana de Burp de atrás (el usuario no la quiere), y dibuja recuadros: payload, código HTTP y parte relevante de la
  respuesta. Ubica el texto con `JTextComponent.modelToView2D` en el componente de texto más grande que lo contenga (ignora
  el campo de búsqueda del editor); si no lo encuentra, enmarca el panel. Resalta el payload con `setSearchExpression`.
- Copiar imagen/captura NO muestra diálogo de confirmación (`MessageWindow.flash` cambia el texto del botón un momento).
- `ui/EvidenceText`: qué señalar (payload por diff contra la línea base, estado y evidencia de la respuesta).
- `core/Analysis.tested()`: "sobre 1 endpoint", parámetros inyectados por ubicación y top 10 de payloads (`relevance()`).
- `dev/Shots3.java`: capturas con pantalla virtual (`xvfb-run`) y una ventana "Burp" simulada.

## v0.5.0 — Gatekeeper JWE dir, descifrado automático, flujos
- **Cifrado** (`crypto/`): solo **RSA-OAEP-256** (`Jwe.rsaOaep256`, `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` + MGF1 SHA-256);
  se eliminaron RSA-OAEP (SHA-1) y RSA1_5/PKCS1 por pedido del usuario (eran sospechosos de incompatibilidad con el backend).
  `Jwe.encryptDir/decryptDir`: header fijo `{"alg":"dir","enc":"A256GCM"}`, IV explícito (= x-iv), valida alg/enc, IV 12 bytes,
  tag 128 bits, clave cifrada vacía y advierte si IV del JWE ≠ x-iv. `Hybrid.ContentFormat` (AES_RAW | JWE_DIR),
  `KeyFormat` (BINARY | BASE64; al descifrar `aesKeyFrom` detecta ambos), `Placement.PARAMS_JWE` + `ParamScope`/`paramFields`.
  `B64.dec` acepta Base64 y Base64URL. `CryptoLog`: protected header/iv/ciphertext/tag + validaciones; nunca la llave
  (solo huella SHA-256); se publica en el Output de Burp. `cli/JweTool`: generador por línea de comandos.
- `core/LiveCrypto` + `ui/CryptoEditors`: pestaña "AppSec Sweep 🔓" en editores de request/response de Burp (descifra;
  en Repeater, editar el texto plano recifra), sesiones recordadas (x-key → llave/IV) y un único `HttpHandler`
  con `X-ASW-Flujo` (flujo previo) y luego `X-ASW-Cifrar` (cifrado al vuelo).
- `Transport`: en PARAMS_JWE el request lógico conserva los parámetros en claro en su lugar (excepción a la convención del
  cuerpo); `sealParams`, `unwrapParams`, `withPlainParams`; respuestas JWE_DIR: cada JWE del JSON se descifra en su lugar.
- **Flujos** (`core/flow`): `Flow` (pasos, variables, extractores, condiciones, onlyIf, reuso/alteración del cable),
  `FlowRunner` (sustituye `{{var}}`/`$VAR:var$`, cifra por ambiente, extrae, evalúa), `FlowGenerator` (1–3 flujos:
  cripto, IDOR, auth, negocio, inyección SQL; no disruptivos). Módulo `Profile.M_FLOW` en las corridas (Engine paso 8),
  pestaña `ui/FlowsPanel`, persistencia cifrada `flows.aswf`. Stepper (AGPL) solo como inspiración: no copiar su código.
- Historial: eliminar corrida/tarjeta/endpoint desde Análisis (clic derecho, Supr) y "Eliminar corrida…" en Tarjetas;
  árboles con `setRoot` y reconstrucción diferida hasta que la pestaña se muestra; la UI se construye en el EDT.
- Pruebas nuevas: `dev/tests/.../core/T6` (descifrado automático), `T7` (flujos contra backend simulado), `dev/Shots4`
  (captura de la pestaña Flujos con xvfb-run). `T4` cubre JWE_DIR, llave Base64 y PARAMS_JWE; `dev/hybrid_server.py`
  verifica JWE_DIR con Python `cryptography`.

## v0.5.1 — x-key / x-iv del request capturado
- `Hybrid.SessionMode` (RANDOM | CAPTURED; perfil `"sesion": "ALEATORIA" | "CAPTURADA"`) y `Profile.sessionOverride` (diálogo de
  la corrida). En CAPTURED, `Transport.fix(session, encKey, encIv)` reenvía los x-key/x-iv EXACTOS del request capturado
  (RSA-OAEP es aleatorio: re-envolver daría otro x-key) y cifra data/parámetros con su llave/IV (`keysFor`, `sealBody`).
  La sesión sale de `unwrap`/`unwrapParams` (privada del gatekeeper) o de `adoptCaptured` (llave AES pedida con
  `Engine.Sink.askAesKey`, no se guarda). `Transport.sameSession()` la comparte con los flujos de la corrida.
  `LiveCrypto.reencrypt` / `encryptIfMarked` conservan x-key/x-iv en CAPTURED. Prueba: `dev/tests/.../core/T8`.
