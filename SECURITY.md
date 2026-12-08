# AppSec Sweep — revisión de seguridad (v0.5.0)

## Flujo de datos
| Dato | Dónde vive | Sale de Burp |
|---|---|---|
| Requests de prueba | Solo hacia el host objetivo, a través de `api.http()` de Burp (respeta el proxy/TLS de Burp) | Solo al objetivo |
| Resultados, request/response, texto plano de mensajes cifrados, tarjetas, alias y perfiles de cifrado | Historial local `~/.appsec-sweep`, cada registro cifrado con AES-256-GCM; llave aleatoria en `~/.appsec-sweep/.key` (permisos solo del usuario) | No |
| Llaves privadas/públicas (JWE e híbrido) | Memoria, leídas desde su ruta al iniciar cada corrida; en el historial solo se guarda la ruta, nunca el contenido | No |
| Sesión B (tokens) | Solo memoria mientras Burp esté abierto (no se guarda en preferencias ni en disco) | No |
| Preferencias de Burp | Solo opciones no sensibles: ruta del perfil, modo, módulos, hilos, retardo, scope, ambiente, opciones de rate limit | No |
| Exportaciones (CSV, JSON, PNG) y portapapeles | Solo cuando el usuario lo pide; ruta elegida por el usuario. Secretos enmascarados por defecto | Solo por acción del usuario |

La extensión **no** abre sockets propios, no usa Burp Collaborator, no tiene telemetría ni llamadas a terceros.
Los dominios de prueba terminan en `.invalid` (RFC 2606, nunca resuelven). Los payloads SSRF apuntan solo a
direcciones locales del servidor probado (127.0.0.1, [::1], 169.254.169.254) y son de lectura.

## Hallazgos de la revisión y correcciones
| # | Severidad | Hallazgo (v0.2) | Corrección (v0.3) |
|---|---|---|---|
| 1 | Alta | Las cabeceras de la sesión B (tokens) se guardaban en las preferencias globales de Burp, persistiendo entre proyectos | Solo en memoria; se borra la clave antigua de las preferencias al abrir el diálogo |
| 2 | Media | Exportaciones y "Copiar evidencia/curl" incluían tokens, cookies, API keys y contraseñas | Enmascarado por defecto (Authorization, Cookie/Set-Cookie, x-api-key, x-session, JWT/JWE, password/token/pin/cvv…). Desactivable en el encabezado |
| 3 | Media | El parser JSON no limitaba el anidamiento: una respuesta maliciosa podía causar `StackOverflowError` | Límite de 256 niveles; JSON inválido → error controlado; las tareas capturan `Throwable` |
| 4 | Media | El descubrimiento podía descargar archivos enormes (heapdump, respaldos) a memoria | Cabecera `Range: bytes=0-4095` para recursos potencialmente grandes |
| 5 | Media | Varias corridas simultáneas podían sumar ráfagas contra el mismo objetivo | Cola de corridas en serie; smuggling y rate limit siempre secuenciales y acotados |
| 6 | Baja | Secretos escritos en texto plano dentro del perfil | Referencias `${env:VARIABLE}` y `${file:ruta}`; el ejemplo ya no contiene valores |
| 7 | Baja | Orígenes CORS con dominio `.example` | Dominio canario `.invalid` |
| 8 | Info | Resultados solo en memoria (se perdían) | Historial persistente en el proyecto de Burp, con borrado total o por tarjeta/endpoint |

## Pruebas no disruptivas
- Inyecciones: detección por indicadores (aritmética 1337×13 = 17381, errores, contenido de archivos). Sin `sleep`, sin JNDI/LDAP externos, sin callbacks.
- Path traversal: solo lectura de archivos de referencia (`/etc/passwd`, `win.ini`, `web.xml`, `application.properties`).
- XXE: solo entidad **interna** (no lee archivos ni hace peticiones).
- Smuggling: solo técnica por tiempos; si hay indicio de CL.TE no se envía TE.CL; cada sospecha se repite y se valida con un request de control.
- Rate limit: 5–200 solicitudes, concurrencia 1–5, se detiene en la primera limitación; solo métodos idempotentes salvo autorización explícita.
- No se envían PUT/PATCH/DELETE reales. Por defecto solo se prueba lo que está en el scope de Burp.

## Cambios de la v0.4
- El historial pasó del proyecto de Burp a una carpeta local cifrada para no perderse al cerrar Burp o usar proyectos temporales.
  Riesgo: quien tenga acceso a la cuenta del usuario puede leer la llave y el historial (mismo nivel que los proyectos de Burp en disco).
  "Borrar TODO el historial" sobrescribe con ceros y elimina los archivos de corridas y metadatos.
- Los perfiles de cifrado guardan cabeceras del ambiente (ej. x-api-key) cifradas; se recomienda `${env:VARIABLE}` en lugar del valor.
- La integración con Burp2Confluence no abre canales nuevos: usa el Organizer de Burp o, si existe, un objeto en memoria de la misma JVM.

## Recomendaciones de uso
- Protege la cuenta del sistema operativo (el historial local y su llave viven en tu perfil de usuario); en equipos compartidos, borra el historial al cerrar cada tarjeta.
- Guarda las llaves de QA fuera del repositorio y referencia secretos con `${env:...}` o `${file:...}`.
- Antes de compartir evidencia, verifica que "Enmascarar secretos" esté activo.
- Usa "Borrar TODO el historial" al cerrar una tarjeta si el proyecto se va a compartir.

## Cambios de la v0.5
- Solo RSA-OAEP-256 para la llave de sesión (sin OAEP SHA-1 ni PKCS#1 v1.5).
- El log criptográfico nunca incluye la llave AES (solo longitud y huella SHA-256); IV, ciphertext y tag sí, porque viajan en claro.
- Flujos y sesiones de cifrado: los flujos se guardan cifrados (AES-256-GCM) en `flows.aswf`; las sesiones x-key → llave/IV
  solo viven en memoria (máx. 2000) y se pierden al descargar la extensión.
- Los flujos generados son no disruptivos: sin sleep, callbacks ni sentencias SQL que modifiquen datos.
- `X-ASW-Flujo` y `X-ASW-Cifrar` se quitan del request antes de enviarlo; los pasos de un flujo nunca reenvían `X-ASW-Flujo`.
