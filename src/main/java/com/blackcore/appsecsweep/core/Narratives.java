package com.blackcore.appsecsweep.core;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Mensajes predeterminados por tipo de prueba: descripción, tipo de validación, impacto, recomendación,
 * por qué NO fue vulnerable (cuando el control funcionó) y por qué SÍ podría serlo (riesgo o hallazgo).
 */
public final class Narratives {
    private Narratives() {}

    public record Template(String title, String description, String validationType, String references, String impact,
                           String recommendation, String whyNot, String whyYes) {}

    static final Map<String, Template> T = new LinkedHashMap<>();
    static {
        T.put(Profile.M_CHARS, new Template("Validación de caracteres especiales",
                "Se envió, uno a uno, cada carácter de la lista de prueba (metacaracteres de SQL, HTML, shell, JSON, rutas, "
                        + "control, Unicode y homoglifos) agregado al valor original de cada parámetro, más un valor vacío y uno de 5000 caracteres.",
                "Validación de entrada por lista blanca (contrato / regex del campo)", "OWASP API8:2023, A05:2025 Injection, WSTG-INPV, ASVS V5.1",
                "Si la API acepta caracteres fuera del formato esperado, el valor llega a capas internas (dominio, adaptadores, core) "
                        + "donde puede detonar inyecciones, errores no controlados o corrupción de datos.",
                "Validar cada campo contra una lista blanca (regex del contrato en APIM y validación en el microservicio), limitar longitudes, "
                        + "normalizar Unicode antes de validar y responder 400 genérico sin detalle técnico.",
                "El servidor rechazó todos los caracteres fuera del formato del campo con una respuesta controlada, sin errores internos ni "
                        + "reflejo del valor: la validación por lista blanca está activa en esta capa.",
                "Aceptar caracteres especiales indica validación por lista negra o inexistente; la combinación adecuada de esos caracteres "
                        + "podría formar un payload de inyección en una capa posterior aunque esta respuesta no lo evidencie."));
        T.put(Profile.M_HEADERS, new Template("Validación de cabeceras obligatorias y de canal",
                "Se eliminaron, vaciaron, alteraron y duplicaron las cabeceras de seguridad (Authorization, x-api-key, x-session, x-guid, "
                        + "x-channel, x-device-ip, etc.), se cruzó el canal y se falsificó la IP de origen.",
                "Autenticación y validación de cabeceras del contrato (APIM / gatekeeper)", "OWASP API2:2023, API8:2023, WSTG-ATHN, ASVS V4",
                "Si una cabecera obligatoria no se valida, se puede omitir la autenticación, suplantar canales o dispositivos y evadir controles "
                        + "aplicados por canal (límites, horarios, montos).",
                "Validar en APIM la presencia y formato de cada cabecera del contrato, atar la sesión al canal y al dispositivo, y no confiar en "
                        + "cabeceras de IP enviadas por el cliente.",
                "Las variantes sin cabecera, vacías o alteradas fueron rechazadas: la capa valida presencia y formato antes de procesar.",
                "Si alguna variante se acepta, la cabecera no se valida en esta capa; un atacante podría omitirla o suplantarla para saltar "
                        + "controles de canal, dispositivo o autenticación."));
        T.put(Profile.M_COOKIES, new Template("Gestión de sesión por cookies",
                "Se eliminó, alteró y truncó cada cookie, en especial la de sesión.",
                "Gestión de sesión", "OWASP A07:2025, WSTG-SESS, ASVS V3",
                "Una sesión que no depende de su cookie permite acceso sin autenticación o fijación de sesión.",
                "Validar la sesión en el servidor en cada request, invalidarla al cerrar sesión y rechazar valores alterados.",
                "Sin la cookie de sesión, o con un valor alterado, el servidor rechazó o redirigió al login.",
                "Si la respuesta es igual sin la cookie, el recurso no exige sesión o la valida en otro lugar: podría exponerse información sin autenticar."));
        T.put(Profile.M_JSON_TYPES, new Template("Validación de tipos de datos",
                "Se cambió el tipo de cada campo JSON: null, arreglo, objeto, booleano, números límite, desbordes y número ↔ texto.",
                "Validación de esquema (tipos)", "OWASP API8:2023, A08:2025, ASVS V5.1",
                "La confusión de tipos puede provocar errores no controlados, evasión de validaciones o deserialización insegura.",
                "Validar el esquema JSON en APIM y en el microservicio (tipos estrictos, sin coerción automática).",
                "Los tipos incorrectos fueron rechazados con una respuesta controlada.",
                "Aceptar tipos distintos indica coerción automática; podría usarse para evadir validaciones de negocio o causar errores internos."));
        T.put(Profile.M_BOUNDARY, new Template("Valores límite y reglas de negocio",
                "Se probaron valores límite por tipo de dato: negativos, cero, desbordes int32/int64, decimales extremos, notación científica, "
                        + "fechas inválidas, correos mal formados y literales especiales.",
                "Validación de rangos y reglas de negocio", "OWASP API6:2023, WSTG-BUSL, ASVS V5.1.3",
                "En montos, cantidades o fechas, aceptar valores fuera de rango puede permitir operaciones con montos negativos, "
                        + "desbordes que invierten valores o transacciones en fechas no válidas.",
                "Definir rangos mínimos y máximos por campo, rechazar negativos y cero donde no apliquen y validar fechas reales.",
                "Los valores fuera de rango fueron rechazados: las reglas de negocio se validan en esta capa.",
                "Aceptar negativos, cero o desbordes en campos monetarios podría permitir fraude o inconsistencias contables; confirmar el efecto real."));
        T.put(Profile.M_INJECTION, new Template("Inyecciones (SSTI, SQL, NoSQL, comandos, LDAP, XPath, CRLF, redirección, SSRF, XXE)",
                "Se enviaron payloads de detección no disruptivos. Cada uno tiene un indicador que solo aparece si la entrada se interpreta: "
                        + "resultado aritmético (1337×13 = 17381), errores del motor de base de datos, cabecera inyectada, redirección al dominio canario o entidad XML expandida.",
                "Neutralización de entradas en intérpretes", "OWASP A05:2025 Injection, API7/API8:2023, WSTG-INPV-05/12/16/18, ASVS V5.2-V5.3",
                "Una inyección permite leer o modificar datos, ejecutar comandos o código en el servidor, o pivotar a la red interna.",
                "Consultas parametrizadas, plantillas sin evaluación de entrada, APIs seguras sin shell, parsers XML sin DTD y listas blancas para URLs.",
                "Ningún indicador apareció en la respuesta: la entrada no se evaluó como expresión, consulta, comando ni entidad.",
                "Si aparece un indicador, la entrada se interpretó como expresión, consulta o comando: un payload completo podría leer o modificar datos "
                        + "o ejecutar código. Aun sin indicadores podría existir inyección ciega o en una capa posterior (dominio, adaptadores, core)."));
        T.put(Profile.M_TRAVERSAL, new Template("Path traversal / inclusión de archivos",
                "Se intentó leer archivos de referencia (/etc/passwd, win.ini, web.xml, application.properties) con secuencias ../, codificadas, "
                        + "doble codificación, ..;/, byte nulo y rutas absolutas en parámetros, JSON y la ruta.",
                "Validación de rutas y archivos", "OWASP A01:2025, WSTG-ATHZ-01, ASVS V12.3",
                "Leer archivos del servidor expone credenciales, configuración y código; combinado con escritura puede llevar a ejecución remota.",
                "Usar identificadores en lugar de rutas, normalizar y validar contra un directorio base y bloquear secuencias de traversal en el gateway.",
                "No se obtuvo contenido de ningún archivo de referencia: la ruta se valida o normaliza correctamente.",
                "Si una variante devolvió contenido de archivo, el servidor resuelve rutas controladas por el usuario y podría exponer cualquier archivo legible."));
        T.put(Profile.M_MASS, new Template("Asignación masiva",
                "Se agregaron campos y parámetros no definidos en el contrato (isAdmin, role, accountId, customerId, status, userId) en JSON, query y form.",
                "Validación de propiedades del objeto", "OWASP API3:2023, ASVS V5.1.2",
                "Si el backend acepta propiedades no previstas, un usuario podría elevar privilegios o modificar datos de otros (dueño de cuenta, estado).",
                "Mapear solo los campos permitidos (DTO explícitos), rechazar propiedades desconocidas en APIM y en el microservicio.",
                "Los campos adicionales fueron rechazados o ignorados sin cambio en la respuesta.",
                "Aceptar el request no prueba que el campo se procesó; si la respuesta cambió o refleja el valor, el backend podría estar asignándolo."));
        T.put(Profile.M_HPP, new Template("Contaminación de parámetros (HPP)",
                "Se duplicaron parámetros al inicio y al final, en notación de arreglo, codificados (%26) y como lista; en JSON se duplicaron claves y se enviaron escalares como arreglos.",
                "Consistencia de parseo de parámetros", "OWASP WSTG-INPV-04",
                "Si gateway y microservicio toman valores distintos del mismo parámetro, se puede evadir la validación de una capa y explotar la otra.",
                "Rechazar parámetros y claves duplicadas en APIM y usar el mismo parser en todas las capas.",
                "Los duplicados fueron rechazados o la respuesta no cambió: no hay diferencia aprovechable entre capas.",
                "Si el valor contaminado (appsec_hpp) aparece o la respuesta cambia, una capa usa un valor distinto al validado."));
        T.put(Profile.M_STRUCT, new Template("Estructura del mensaje",
                "Se enviaron JSON malformado, raíz de tipo distinto, claves duplicadas, anidamiento excesivo, cuerpo vacío y Content-Type distinto al del contrato.",
                "Validación de estructura y Content-Type", "OWASP API4:2023, API8:2023",
                "Un parser permisivo puede causar errores no controlados, consumo excesivo de recursos o evasión de validaciones.",
                "Validar Content-Type y esquema en APIM, limitar profundidad y tamaño del cuerpo.",
                "Los mensajes mal formados fueron rechazados con respuesta controlada.",
                "Aceptar estructuras inválidas o responder 5xx indica un parser permisivo que podría usarse para denegación de servicio o evasión."));
        T.put(Profile.M_METHOD, new Template("Métodos HTTP permitidos",
                "Se enviaron TRACE, OPTIONS, HEAD, un método no definido en el contrato y X-HTTP-Method-Override.",
                "Restricción de métodos", "OWASP API8:2023, WSTG-CONF-06",
                "Métodos no previstos pueden exponer funciones administrativas, evadir controles por método o habilitar XST.",
                "Permitir solo los métodos del contrato en APIM y deshabilitar TRACE y los overrides de método.",
                "Los métodos no definidos fueron rechazados (405/400).",
                "Si un método no previsto responde 2xx, podría existir lógica alternativa no protegida por los mismos controles."));
        T.put(Profile.M_AUTHZ, new Template("Control de acceso con otra sesión (BOLA/BFLA)",
                "Se repitió el request del usuario A con la sesión del usuario B.",
                "Autorización a nivel de objeto y función", "OWASP API1:2023, API5:2023, WSTG-ATHZ, ASVS V4.2",
                "Acceder a recursos de otro usuario expone datos personales o financieros y permite operar sobre cuentas ajenas.",
                "Validar en el microservicio que el recurso pertenece al usuario autenticado en cada operación.",
                "La sesión B fue rechazada: el recurso está ligado al usuario dueño.",
                "Si la sesión B obtiene una respuesta equivalente, cualquier usuario podría acceder a recursos ajenos (BOLA)."));
        T.put(Profile.M_PATH_ID, new Template("Referencia directa a objetos en la ruta (IDOR)",
                "Se cambiaron los identificadores numéricos o UUID de la ruta por valores cercanos (±1, 0).",
                "Autorización a nivel de objeto", "OWASP API1:2023, ASVS V4.2.1",
                "Enumerar identificadores permite leer o modificar recursos de otros clientes.",
                "Validar la propiedad del recurso y preferir identificadores no predecibles.",
                "Los identificadores ajenos fueron rechazados.",
                "Si otro ID devuelve datos, verificar si pertenecen a otro cliente: sería un IDOR."));
        T.put(Profile.M_ENCODED_ID, new Template("Identificadores codificados (IDOR sobre IDs opacos)",
                "Se decodificaron IDs en Base64/Base64URL/hex/GID, se alteró el número interno y se volvieron a codificar con el mismo formato.",
                "Autorización a nivel de objeto", "OWASP API1:2023, A01:2025",
                "Codificar un ID no lo protege: si el servidor acepta el ID alterado, se pueden recorrer recursos de otros usuarios.",
                "Validar la propiedad del recurso en el servidor; usar identificadores aleatorios o firmados.",
                "El ID alterado fue rechazado: la codificación no es el único control.",
                "Si el ID alterado devuelve datos, el identificador solo está ofuscado y es enumerable."));
        T.put(Profile.M_WEB, new Template("Configuración de seguridad web",
                "Se revisaron en la respuesta las cabeceras de seguridad (HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, Cache-Control), "
                        + "los flags de cookies, la divulgación de versión y CORS con orígenes no confiables.",
                "Configuración segura", "OWASP A02:2025 Security Misconfiguration, API8:2023, ASVS V14.4",
                "Cabeceras ausentes o CORS permisivo facilitan clickjacking, robo de sesión, caché de datos sensibles o lectura cruzada desde otros orígenes.",
                "Configurar las cabeceras en el gateway, cookies con Secure/HttpOnly/SameSite, ocultar versiones y restringir CORS a orígenes conocidos.",
                "Las cabeceras y la política CORS revisadas están configuradas correctamente.",
                "Cada cabecera faltante amplía la superficie de ataque del cliente; un CORS que refleja orígenes con credenciales permite leer datos del usuario desde otro sitio."));
        T.put(Profile.M_JWE, new Template("Cifrado de mensajes (gatekeeper)",
                "Se enviaron mensajes sin cifrar, con llave/IV ausentes, vacíos, alterados o intercambiados, texto cifrado alterado o truncado, "
                        + "llaves cifradas con otra llave pública o con un padding no configurado, y el mensaje capturado repetido.",
                "Confidencialidad e integridad del canal de mensajes", "OWASP A04:2025 Cryptographic Failures, API8:2023, ASVS V6, V9",
                "Si el gatekeeper acepta mensajes no íntegros o sin cifrar, el cifrado no protege: se pueden manipular operaciones o repetirlas.",
                "Rechazar todo mensaje que no descifre y autentique (GCM o MAC), aceptar solo el algoritmo y padding configurados y agregar "
                        + "protección contra repetición (timestamp/nonce firmado).",
                "Todas las variantes manipuladas fueron rechazadas: el gatekeeper solo procesa mensajes íntegros cifrados con su llave.",
                "Si una variante fue aceptada, el gatekeeper no verifica integridad o acepta configuraciones débiles; un atacante podría alterar o repetir operaciones."));
        T.put(Profile.M_DISCOVERY, new Template("Exposición de recursos y archivos sensibles",
                "Se buscaron rutas sensibles según la tecnología detectada (actuator, consolas, .git, .env, respaldos, swagger, etc.) en la raíz y en los prefijos del servicio.",
                "Exposición de información y superficie", "OWASP API9:2023, A02:2025, WSTG-CONF-04/05",
                "Un recurso expuesto puede revelar credenciales, configuración, código o funciones administrativas.",
                "Deshabilitar o proteger endpoints de gestión, no publicar archivos de configuración ni respaldos y filtrar rutas en el gateway.",
                "Los recursos sensibles no están expuestos (404 o respuesta genérica).",
                "Un recurso protegido (401/403) existe y podría quedar expuesto por otra vía; uno accesible con contenido es una exposición directa."));
        T.put(Profile.M_SMUGGLING, new Template("HTTP Request Smuggling",
                "Se enviaron sondas por tiempos CL.TE y TE.CL con 9 variantes de Transfer-Encoding sobre HTTP/1.1, con request de control y confirmación 2/2.",
                "Consistencia de parseo HTTP entre proxy y servidor", "OWASP WSTG-INPV-15",
                "La desincronización permite secuestrar requests de otros usuarios, evadir controles del gateway o envenenar caché.",
                "Normalizar y rechazar requests ambiguos (CL y TE juntos, TE ofuscado) en el front-end y usar HTTP/2 extremo a extremo.",
                "Las sondas respondieron sin desincronización o fueron rechazadas.",
                "Un timeout reproducible indica que front-end y back-end interpretan distinto el cuerpo; confirmar con HTTP Request Smuggler."));
        T.put(Profile.M_RATELIMIT, new Template("Control de tasa (throttling)",
                "Se envió una ráfaga acotada que se detiene en la primera limitación y se probó la evasión con cabeceras de IP.",
                "Limitación de recursos y tasa", "OWASP API4:2023, WSTG-BUSL-05",
                "Sin límite de tasa se facilita fuerza bruta, enumeración, abuso de operaciones y denegación de servicio.",
                "Aplicar límites por usuario, token y origen en APIM, con 429 + Retry-After, sin confiar en cabeceras de IP del cliente.",
                "La API limitó la tasa y no se pudo evadir con cabeceras de IP.",
                "Si no hubo limitación o se evadió cambiando la IP declarada, la API es susceptible a abuso automatizado."));
        T.put(Profile.M_FLOW, new Template("Flujo de verificación",
                "Se ejecutó un flujo de varios pasos que comparte variables entre requests (línea base, variaciones y confirmación), "
                        + "generado a partir del request: replay e integridad del cifrado del gatekeeper, IDOR/BOLA, autenticación, reglas de negocio o confirmación de inyección SQL.",
                "Verificación de comportamiento en varios pasos", "OWASP API1:2023 (BOLA), API2:2023 (autenticación), API6:2023 (flujos de negocio), WSTG-INPV-05, WSTG-CRYP",
                "Un flujo que confirma la hipótesis muestra una vulnerabilidad explotable en secuencia (p. ej. acceso a datos de otro cliente o reutilización de mensajes cifrados).",
                "Corregir el control que el paso señala (autorización por recurso, verificación de firma/tag, anti-replay con nonce/timestamp, validación de reglas de negocio o consultas parametrizadas).",
                "Cada paso respondió como se esperaba de un control efectivo: la hipótesis no se confirmó.",
                "El paso señalado respondió como lo haría un backend vulnerable; confirmar manualmente con el mismo flujo en la pestaña Flujos."));
        T.put(Profile.M_TECH, new Template("Identificación de tecnología",
                "Se identificó la tecnología a partir de cabeceras, cookies y páginas de error.", "Divulgación de información", "OWASP WSTG-INFO-02",
                "Conocer la tecnología orienta ataques específicos.", "Ocultar cabeceras y páginas de error que revelen la tecnología.",
                "Informativo.", "Informativo."));
        T.put(Profile.M_BASELINE, new Template("Línea base", "Request original sin modificar.", "-", "-", "-", "-", "-", "-"));
    }

    public static Template of(String module) {
        Template t = T.get(module);
        return t != null ? t : new Template(module, "Prueba " + module, "-", "-", "-", "-", "-", "-");
    }
}
