# Documentación de `backend/api`

Texto completo movido desde el código. En los `.py` quedan solo comentarios cortos.


## app.py

API HTTP de Tracewell.

REGLA: este módulo solo ORQUESTA. Arma la app (reglas, contexto, ciclo de
vida, seguridad, errores, rutas, frontend); las rutas viven en `routes_*`, el
estado y casos de uso en `controllers`, y el análisis en `domain`. Si alguna vez te tienta poner
lógica de análisis acá, va en `domain`.


### Funciones y clases


**`_mount_frontend`**: Sirve el frontend compilado. Va al final: así "/" no tapa a /api. Si todavía no se compiló el frontend (Paso 8), la API funciona igual.


**`create_app`**: Fábrica de la app. Las dependencias externas (carpetas, fuente de captura, listado de interfaces, muestreo de procesos) se inyectan: así los tests no tocan la red real ni los archivos del usuario. `sampler_factory` en None desactiva la columna Proceso.


### Notas del código

- `create_app`: Se resuelve al llamar (no al crear): así `backend.api.app.analyze` sigue siendo parcheable.
- `_shutdown`: el monitoreo de cortes es un hilo de fondo: no debe sobrevivir al cierre


## errors.py


### Funciones y clases


**`_unexpected_handler`**: Red de seguridad: un fallo imprevisto responde JSON genérico (igual que el resto de la API) y el detalle va solo al log del servidor. El mensaje de `exc` NO se devuelve: podría traer rutas del usuario o datos internos.


**`_validation_handler`**: el 422 de FastAPI sin cambios (`{"detail": [{type, loc, msg, input, ctx?}]}`). Si no se puede serializar lo recibido (surrogate UTF-16 suelto, `NaN`, `Infinity`) responde 422 con solo `type`, `loc` y `msg` (antes: 500). Una ruta con carácter nulo en `/api/analyze`, `/api/analyze/jobs` o `/api/iocs` responde 404 `el archivo no existe`.


## security.py


### Funciones y clases


**`make_token_check`**: Dependencia global que exige el token de la API (cabecera `X-Tracewell-Token`, con `secrets.compare_digest` sobre bytes) o, solo en un GET de descarga, un ticket de un solo uso (`TicketStore`, `?ticket=`). El token es obligatorio (vacío o `None` lanzan `ValueError`); `create_app` genera uno al azar si no se le pasa y apaga siempre `/docs`, `/redoc` y `/openapi.json`. Ver `docs/desarrollo.md`.


**`install_local_only`**: Instala los chequeos de Host y de Origin. La API puede leer rutas locales (/api/analyze) y escuchar en localhost, y CUALQUIER página que el usuario abra en su navegador puede intentar pegarle a localhost (CSRF) o resolver su propio dominio a 127.0.0.1 (DNS rebinding). Dos defensas baratas: 1. Host: solo nombres locales (frena el DNS rebinding, que llega con el Host del dominio atacante). 2. Origin: si el navegador manda uno, debe ser local (frena el CSRF). Sin Origin (curl, TestClient, la propia app al navegar) se permite.


## server.py

Arranca la API en un hilo, en un puerto libre de esta misma máquina.

Por qué existe: la ventana de escritorio necesita la API corriendo en segundo
plano y poder pararla al cerrarse, sin bloquear la ventana. Esto es lo único
que sabe "levantar" la API; `main.py` solo lo usa y abre la ventana.

Dos decisiones de seguridad y robustez:
- Escucha SOLO en 127.0.0.1. La API puede leer archivos locales (`/api/analyze`):
  exponerla a la red sería regalar la lectura de archivos de la máquina.
- El puerto lo elige el sistema operativo (puerto 0) y el socket se entrega ya
  abierto a uvicorn: así no hay una "carrera" entre buscar un puerto libre y
  que otro proceso lo tome antes de que lo usemos.


### Funciones y clases


**`start_in_thread`**: Levanta la API en un hilo y devuelve cuando ya responde. `app_kwargs` se pasan a `create_app` (carpetas, fuente de captura...). Los hilos de uvicorn no instalan manejadores de señales: la señal la maneja el programa principal.


### Notas del código

- `start_in_thread`: La app se arma ANTES de abrir el socket: si las reglas están mal, no queda un socket abierto.

## Carpetas permitidas y reglas de usuario (parámetros de `create_app`)

- Carpeta temporal: ya no hay `<temp>/tracewell` fija en la lista (en Linux multiusuario otro usuario podía crearla antes). Nada escribía allí: las capturas en vivo usan `tempfile.mkdtemp` (`tracewell_*`, permisos 0700) y el análisis de su resultado no pasa por la lista. Para abrir otra carpeta, `TRACEWELL_ALLOWED_DIRS`.
- Rutas del frontend (SPA): `SPAStaticFiles` (`app.py`) sirve `index.html` ante cualquier GET/HEAD que no sea archivo existente, no empiece con `/api` y no tenga extensión (`/capturas/alertas` al recargar). Los archivos faltantes (`/assets/x.js`) y `/api/...` inexistentes siguen en `404`; el recorrido de rutas (`..`) lo bloquea `StaticFiles`; las cabeceras de seguridad y la CSP se aplican igual (middleware externo).
- Versión: `VERSION` (`controllers/state.py`) sale de `pyproject.toml` (raíz) y, si no está, de la metadata del paquete instalado.
- `allowed_dirs`: carpetas desde las que `/api/analyze` y `/api/iocs` abren archivos (variable `TRACEWELL_ALLOWED_DIRS`; por defecto solo Descargas; `samples/` y la carpeta de captura en vivo se suman siempre; el diálogo nativo autoriza el archivo elegido con `grants=FileGrants()`; `/api/iocs` exige `.txt`, `.csv`, `.json`, `.stix` o `.ioc`). La ruta se resuelve con `Path.resolve()`; fuera de la lista responde `403` y `/api/analyze` solo admite `.pcap`, `.pcapng`, `.cap` (`400`). Lógica en `backend/domain/files.py`. El selector de archivos de la ventana (`main.py`) abre en la primera carpeta permitida que existe, y el `403` explica cómo agregar otra con `TRACEWELL_ALLOWED_DIRS`.
- `user_rules_dir`: carpeta escribible donde `POST /api/rules` guarda las reglas nuevas (variable `TRACEWELL_USER_RULES_DIR`; ver `backend/domain/rules/README.md`). Errores de escritura: `403` sin permiso, `500` otro fallo de disco.
- `api_token`: opcional; si falta se genera uno aleatorio y queda en `app.state.api_token`.

## Exportar alertas a un SIEM (`GET /api/export/siem`)

Descarga las alertas del análisis actual como texto, una línea por alerta (formatos en
`backend/domain/export/README.md`, sección `siem.py`). Exige el token (cabecera `X-Tracewell-Token`) o un ticket
de descarga de `POST /api/download-ticket` con `{"path": "/api/export/siem"}`, que se pasa como `?ticket=` (un
solo uso, 30 s) para los enlaces `<a download>`.

| Parámetro | Valores | Defecto |
|---|---|---|
| `format` | `ecs` (NDJSON), `cef`, `syslog` (RFC 5424 con CEF) | `ecs` |
| `min_severity` | `low`, `medium`, `high`, `critical`: solo esa severidad o mayor | todas |

Respuestas: `200` con `Content-Disposition: attachment` (`tracewell-alerts.ndjson`, `.cef` o `.log`; el cuerpo
queda vacío si no hay alertas); `409` si no hay captura cargada; `422` si `format` o `min_severity` no son válidos;
`401` sin token. No lleva rutas, nombres de archivo ni secretos (la contraseña de FTP va como `<oculta>`).

```
curl -H "X-Tracewell-Token: $TOKEN" "http://127.0.0.1:PUERTO/api/export/siem?format=cef&min_severity=high"
```

## Lista de reglas (`GET /api/rules`)

`{"items": [...], "example": {...}}`. Cada elemento de `items`: `id`, `name`, `severity`, `detector` (string),
`custom` (bool) y `mitre_technique`, `mitre_name`, `mitre_tactic` (string o null si la regla no los tiene; hoy
la carga de reglas exige los tres).

## Identificador de alerta

`GET /api/alerts` y los eventos `kind: "alerta"` de `GET /api/case-timeline` llevan `id`: entero >= 0, la
posición de la alerta en el análisis actual (se numera antes de filtrar u ordenar). Vale mientras dure ese
análisis; con otro análisis cambia. No va en el export JSON ni en el HTML ni en el de SIEM, y `Alert` no cambia.

## Ritmo de una alerta de beaconing (`GET /api/alerts/{id}/beacon`)

Sin parámetros: origen, destino, puerto y protocolo salen de la alerta. Se calcula solo a pedido y relee el
tramo del pcap de las conversaciones que coinciden.

| Campo | Tipo | Detalle |
|---|---|---|
| `src`, `dst` | string | IP normalizadas |
| `port` | int | puerto de destino |
| `protocol` | `"TCP"` o `"UDP"` | |
| `events` | int | eventos analizados (máx. 1000), igual a `len(times)` |
| `truncated` | bool | hubo más de 1000 eventos, más de 200 conversaciones, se llegó al tope de paquetes o el análisis alcanzó el tope de sesiones |
| `times` | float[] | epoch, en orden de captura |
| `intervals` | float[] | diferencias entre instantes consecutivos |
| `median`, `mad`, `mean` | float o null | null con menos de 2 eventos |
| `ratio` | float o null | `mad / median`; null además si la mediana no es positiva |
| `histogram` | `[{from, to, count}]` | máx. 20 tramos de igual ancho; el último incluye `to`; vacío sin intervalos |
| `at_alert` | `{events, median, mad, ratio}` o null | valores cuando el detector habría alertado |
| `thresholds` | `{min_events, min_interval_seconds, max_jitter}` | de la regla que generó la alerta |
| `regular` | bool o null | sobre los eventos analizados; null con menos de `min_events` |
| `session_ids` | int[] | conversaciones que coinciden (máx. 200) |
| `wireshark_filter` | string | el mismo criterio que el filtro de la alerta |

Errores (`{"detail": texto}`): `401` sin token; `409` sin captura; `404` la alerta no existe o no hay
conversaciones que coincidan; `422` la alerta no es de beaconing, su evidencia no sirve (puerto, protocolo o
IP) o `id` no es un entero. Una conversación sin ningún evento responde `200` con `events: 0`.

## Agregados de «Análisis de datos» (`GET /api/analytics`)

Sin parámetros. Se calcula a pedido sobre lo que el análisis ya tiene en memoria: no relee el pcap. Sin NaN ni
Infinity.

| Campo | Tipo | Detalle |
|---|---|---|
| `sessions_total` | int | sesiones registradas |
| `truncated` | bool | se alcanzó el tope de sesiones o la tabla DNS descartó filas. Los «máx. N» de abajo no cuentan |
| `destinations` | `[{ip, sent, received, sessions}]` | máx. 15 IP globales por `sent + received` desc; solo sesiones con exactamente un extremo global. `sent`: bytes del otro extremo hacia esa IP; `received`: al revés |
| `ports` | `[{protocol, port, sessions, bytes, service}]` | máx. 15 TCP/UDP por sesiones desc; `port` es el de destino de la sesión; `service` string o null |
| `heatmap` | `{start, bin_seconds, bins, hosts: [{ip, values}]}` | `bins` 0..48; máx. 12 equipos locales (ni globales ni multicast), como cualquiera de los extremos; `values` (largo `bins`) cuenta sesiones por `first_ts` |
| `durations` | `[{label, count}]` | siempre los 5: `< 1 s`, `1–10 s`, `10–60 s`, `1–10 min`, `> 10 min` |
| `sizes` | `[{label, count}]` | siempre los 6: `< 1 KB`, `1–10 KB`, `10–100 KB`, `100 KB–1 MB`, `1–10 MB`, `> 10 MB` (KB = 1024) |
| `dns_domains` | `[{name, queries}]` | máx. 15 por consultas desc (suma los tipos; sin las de 0 consultas) |
| `alerts` | `{start, bin_seconds, items: [{t, counts}]}` | máx. 48 tramos, con los vacíos intermedios; `t` es el inicio del tramo; `counts` trae siempre `low`, `medium`, `high`, `critical`; usa `first_ts` de cada alerta |

Tramos de tiempo (`heatmap` y `alerts`, cada uno con su propio inicio): `bin_seconds = max(rango / 48, 1)` y los
necesarios hasta 48; el instante final cae en el último. En duraciones y tamaños, un valor igual a un límite cae
en el tramo de arriba (10 min exactos es `> 10 min`). Vacío: `heatmap` = `{start: null, bin_seconds: 0, bins: 0,
hosts: []}` (también si no hay equipos locales) y `alerts` = `{start: null, bin_seconds: 0, items: []}`.

Errores (`{"detail": texto}`): `401` sin token; `409` sin captura.

## Análisis como trabajo (`/api/analyze/jobs`)

Mismo análisis que `POST /api/analyze` (que no cambia), con avance y cancelación. Exigen token.

- `POST /api/analyze/jobs`, body `{"path": str}`: **202** `{"job_id": str}`. Ruta, carpeta permitida, extensión,
  cabecera y tipo de enlace se validan antes de crear el trabajo, con los mismos códigos y `detail` que
  `POST /api/analyze` (400, 403, 404, 422). **409** si ya hay un trabajo corriendo.
- `GET /api/analyze/jobs/{job_id}`: **200** con los siete campos siempre: `job_id`, `state` (`running`, `done`,
  `error`, `cancelled`), `packets` (int), `bytes_read` (int), `total_bytes` (int), `error` (str o null) y `summary`
  (la respuesta de `POST /api/analyze`, o null si no es `done`). **404** si el trabajo no existe.
- `DELETE /api/analyze/jobs/{job_id}`: **200** con el mismo cuerpo; idempotente; un trabajo terminado devuelve su
  estado final. **404** si no existe.

El avance se actualiza cada `PROGRESS_EVERY` (1024) paquetes; `bytes_read` es la posición leída del archivo.
La captura anterior (con sus notas y temporales) queda intacta hasta que el trabajo termina bien. Cargar la demo,
`POST /api/analyze`, detener la captura en vivo o `DELETE /api/capture` dejan en `cancelled` un trabajo pedido antes.
Una carga sincrónica pedida **antes** que el trabajo no lo cancela;
si termina después de que el trabajo se publicó, se descarta. `POST /api/analyze`, `/api/demo` y
`/api/live/stop` responden **409** (`{"detail": "resultado descartado: ..."}`) cuando su resultado llega después de
aplicar una carga o un cierre pedidos más tarde. Se conserva solo el último trabajo: al empezar
otro, el id anterior da 404. Un fallo durante la lectura da `state: "error"`; si es inesperado, `error` es
`"error interno"` y el traceback va al log. Al cerrar la app se cancela y se espera al hilo (hilo `daemon`).

## Filtro por tiempo (`from`, `to`)

`GET /api/sessions`, `/api/stats`, `/api/export` y `/api/pcap` comparten `protocol`, `ip`, `port` y ahora `from`
y `to` (opcionales, epoch en segundos, con decimales). Entra la sesión si `last_ts >= from` y `first_ts < to`
(`from` inclusivo, `to` exclusivo): es solapamiento con `[from, to)`, no «empezó dentro». `422` si un valor no es
un número finito o si `from >= to`. En el export, `filters` incluye `from`/`to` solo si se mandaron
(`schema_version` sigue en 1). `/api/stats` y el export suman los totales completos de cada sesión que entra, y
`/api/pcap` trae todos sus paquetes, también los de fuera del tramo. Como en los otros filtros, el export filtra
`sessions` y `stats`, no `alerts`.

Con `/api/analytics`, un tramo es `[t, t + bin_seconds)`. Dos avisos: el `heatmap` cuenta sesiones por
`first_ts`, así que el filtro puede devolver más (las que ya estaban abiertas); y el último tramo incluye el
instante final, así que para él conviene mandar solo `from`. `/api/timeline` cuenta paquetes, no sesiones.

## Conexiones para las pantallas gráficas (`GET /api/network`)

Sin parámetros. Mismo token que el resto; `409` sin captura y `401` sin token. Se calcula a pedido sobre las
sesiones y alertas en memoria: no relee el pcap. Sin NaN ni Infinity.

| Campo | Tipo | Detalle |
|---|---|---|
| `sessions_total` | int | sesiones registradas |
| `truncated` | bool | el análisis alcanzó el tope de sesiones. Los topes de abajo no cuentan |
| `flows[]` | máx. 150 | una fila por (`client`, `server`, `protocol`, `port`); primero las que tienen alerta, después por bytes |
| `others` | objeto | `flows`, `sessions`, `sent`, `received` (int) de lo que no entró en `flows` |
| `series` | objeto | `start` (float o null), `bin_seconds` (float), `services`, `bytes`, `outbound`, `inbound` |
| `points[]` | máx. 500 | sesiones: primero las que tienen alerta, después por bytes |

- `flows[]`: `client`, `server` (IP), `protocol`, `port` (int o null: puerto del servidor), `service` (nombre de
  `SERVICES`, `"TCP/4444"` o, sin puerto, el protocolo), `sent` (bytes cliente a servidor, con cabeceras),
  `received`, `sessions`, `first_ts` y `last_ts` (float o null), `client_internal`, `server_internal` (ni
  externo ni multicast), `encrypted_by_port` (solo por número de puerto: no se mira el contenido), `severity`
  (la máxima de las alertas ligadas, o null) y `alerts` (hasta 3 títulos sin repetir, de más a menos severo).
- `points[]`: `session_id` (int, el `id` de `/api/sessions`), `client`, `server`, `port`, `service`,
  `duration` (float, 0 o más; 0 si no es finita), `bytes`, `alert` (bool).
- `series`: hasta 48 tramos de 1 s o más. `bytes[i]` corresponde a `services[i]`: hasta 5 servicios por bytes y
  `"Otros"` si hay más. **Es una aproximación:** los bytes de cada sesión se reparten en partes iguales por
  segundo entre su primer y último paquete, así que no muestra ráfagas. `outbound` e `inbound` cuentan solo las
  sesiones con exactamente un extremo externo, vistas desde la red interna. Las sesiones sin instantes finitos
  no entran; si ninguna tiene, `start` es null, `bin_seconds` 0 y las listas van vacías.
- Cliente y servidor se infieren igual que la columna `direction` de Sesiones.
- Las alertas se ligan igual que en `/api/triage` (equipos, protocolo, puerto de la evidencia y momento): las
  que no se pueden ligar con certeza no aparecen, aunque sigan en `/api/alerts`.

## Puntaje por conversación (`GET /api/triage`)

Query: `limit` entero 1..200 (por defecto 50). El puntaje ordena qué revisar primero; **no es probabilidad de
ataque** y no tener puntaje no significa «limpio». Se calcula a pedido, sin releer el pcap.

| Campo | Tipo | Detalle |
|---|---|---|
| `items` | lista | solo `score > 0`; `score` desc y, a igual puntaje, `session_id` asc |
| `items[].session_id`, `score` | int | `score` es la suma de `parts[].points` (sin tope) |
| `items[].parts` | `[{key, label, points, detail}]` | textos en español; `key` está en `weights` y **puede repetirse** (dos reglas de la misma severidad): no sirve como identificador de fila |
| `items[].protocol`, `src_ip`, `dst_ip` | string | |
| `items[].src_port`, `dst_port` | int o null | null en ICMP y otros sin puertos |
| `items[].first_ts`, `last_ts` | float | epoch |
| `items[].bytes` | int | |
| `scored` | int | conversaciones con puntaje, estén o no en `items` |
| `truncated` | bool | `scored > len(items)` o el análisis alcanzó el tope de sesiones |
| `weights` | `[{key, label, points}]` | los 7 pesos posibles |

Pesos: `alert_critical` 40, `alert_high` 30, `alert_medium` 15, `alert_low` 5 (una vez por regla), `ioc` 40,
`external_upload` 20, `remote_access_external` 15. Criterios y correspondencia de alertas en
`backend/domain/analysis/README.md` (sección `triage.py`).

Errores: `401` sin token; `409` sin captura (`{"detail": texto}`); `422` `limit` inválido (el `detail` de la
validación de FastAPI es una lista).

## Conexiones internas de administración (`GET /api/lateral`)

Sin parámetros.

| Campo | Tipo | Detalle |
|---|---|---|
| `nodes` | `[{ip}]` | máx. 200, en orden de aparición en `edges` |
| `edges` | lista | máx. 500; una por (`src`, `dst`, `port`), ordenadas por `first_ts` y `first_session_id` |
| `edges[].src`, `dst` | string | quien inició y a quién |
| `edges[].service` | `"SMB"`, `"RDP"`, `"WinRM"`, `"SSH"` o `"LDAP"` | por número de puerto |
| `edges[].port`, `sessions` | int | |
| `edges[].first_ts` | float | primera conexión **observada** de esa arista |
| `edges[].first_session_id` | int | su sesión |
| `truncated` | bool | un tope dejó aristas afuera o el análisis alcanzó el tope de sesiones |

Puede haber varias aristas entre los mismos equipos (puertos distintos). La interfaz debe decir que la primera
observada no prueba el primer salto. Errores (`{"detail": texto}`): `401` sin token; `409` sin captura.

## Archivos transferidos (`GET /api/artifacts`)

Sin parámetros. Archivos de FTP y SMB2 en claro (`backend/domain/artifacts/README.md`). El primer pedido relee
el pcap entero; el resultado queda en memoria para esa captura y se suelta al cerrarla, cambiarla o si el
archivo cambia en disco (entonces se relee y los `id` pueden cambiar).

Respuesta: `artifacts` (lista, en orden de `first_packet`), `capped` (bool: se llegó a un tope, puede faltar
algo) y `unsupported` (`{texto: int}`, lo visto y no interpretado). Cada artefacto:

| Campo | Tipo | Detalle |
|---|---|---|
| `id` | int | posición en la lista |
| `protocol` | `"FTP"` o `"SMB2"` | |
| `direction` | `"descarga"` o `"subida"` | vista desde el cliente |
| `name` | string | tal como viajó (sin controles); solo para mostrar |
| `safe_name` | string | `[A-Za-z0-9._-]`, máx. 80 |
| `kind`, `risky` | string, bool | por los primeros bytes |
| `client_ip`, `server_ip` | string | |
| `client_port`, `server_port` | int o null | |
| `size` | int | bytes obtenidos |
| `expected_size` | int o null | |
| `first_packet` | int | índice de paquete (como `/api/packets/{index}`) |
| `sha256` | string o null | null si no está completo |
| `complete` | bool | |
| `issues` | string[] | vacío si está completo |

`GET /api/artifacts/{id}/body`: `200` `application/octet-stream` con `X-Content-Type-Options: nosniff` y
`Content-Disposition: attachment; filename="<safe_name>.bin"` (nunca `name`). `404` si el id no existe (también
negativo) o el artefacto está incompleto; `422` si no es un entero.

Ambas exigen el token (`401`) y solo atienden a esta máquina (Host `400`, Origin `403`). La descarga admite
además un ticket de un solo uso (30 s): `POST /api/download-ticket` con `{"path": "/api/artifacts/{id}/body"}`
y luego `?ticket=`. La lista no admite ticket. `409` sin captura (mismo `detail` que `/api/http`) o si la captura
cambia mientras se lee; `404` si el archivo ya no está; `422` si quedó dañado.

## ASN y país (`/api/ip-database`)

Base **local que aporta el usuario** (formatos y topes en `backend/domain/enrichment/README.md`). Tracewell no
incluye ni descarga ninguna. Queda en memoria hasta quitarla o cerrar la app; sobrevive al cambio de captura.
No necesita una captura cargada.

- `GET /api/ip-database`: estado.
- `POST /api/ip-database`, body `{"path": str}` (1 a 4096): carga y responde el estado. Tarda varios segundos con
  una base grande.
- `DELETE /api/ip-database`: la quita y responde el estado. Es idempotente.

| Campo | Tipo | Detalle |
|---|---|---|
| `loaded` | bool | |
| `source` | string o null | solo el nombre del archivo |
| `ranges` | int | rangos con ASN o país (IPv4 + IPv6) |
| `fields` | string[] | qué trae la base: `["country"]`, `["asn","org"]` o `["asn","country","org"]` |
| `attribution` | `{text, url}` o null | si no es null, mostrarlo como enlace donde se vean estos datos |

`attribution` es `{"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}` si el nombre contiene
`dbip` (sin contar `-` ni `_`) o el archivo es CSV de 3 o 4 columnas. Ante la duda, atribuye.

Errores (`{"detail": texto}`): `401` sin token; `400` extensión distinta de `.csv`/`.tsv` o la ruta es una
carpeta o no es un archivo normal; `403` fuera de las carpetas permitidas (y no elegido en el diálogo) o sin
permiso de lectura; `404` no existe; `409` hay otra carga en curso (`POST` y `DELETE`); `422` archivo inválido
(número de línea, nunca su contenido), demasiado grande, o **cualquier ruta de red, aun autorizada** (más
estricto que con las capturas). Body mal formado: `422` con la lista de FastAPI. Si falla, queda la base anterior.

### Campos aditivos con la base cargada

`geo` = `{"asn": int|null, "country": string|null (2 letras), "org": string|null (máx. 120)}`. La clave **falta**
(no es null) sin base, si la IP no es unicast pública o si la base no la cubre. `org` es texto del archivo, sin
escapar: mostrarlo como texto. El país es el que dice la base, no prueba dónde está el equipo.

| Ruta | Campos nuevos |
|---|---|
| `GET /api/sessions` | `items[].src_geo`, `items[].dst_geo` |
| `GET /api/hosts` | `items[].geo` |
| `GET /api/analytics` | `destinations[].geo` |

No van en `/api/export` (`schema_version` sigue en 1), el informe HTML, SIEM, `/api/hosts/by-mac`, `/api/graph`
ni `/api/network`.

## QUIC (`items[].quic` de `GET /api/sessions`)

Solo en las sesiones donde se leyó un Initial del cliente (v1 o v2, datagrama de 1200 bytes o más); en las demás
la clave falta, y eso **no** prueba que no sea QUIC.

| Campo | Tipo | Detalle |
|---|---|---|
| `version` | `"1"` o `"2"` | |
| `status` | `"ok"` o `"sin_criptografia"` | el segundo: se reconoció la cabecera pero **no se descifró** (falta `cryptography`) |
| `sni`, `alpn` | string o null | `alpn`: el primero que ofrece el cliente. Con `sin_criptografia`, null |
| `ja4` | string o null | JA4 con `q`; no se compara contra la lista de la regla `malicious_ja4` |

Con `sni`, la sesión también trae `host` y ese nombre cuenta para IOC de dominio, triaje y explicación. Con
`ok` no se descifra el tráfico: solo el saludo, cuyas claves son públicas. Si el ClientHello no llega completo
(captura a medias o recortada) no hay `quic`.

## DoH (`doh`)

`{"level": "posible"|"observado", "reason": string}`. La clave falta si no hay indicio: no significa que no se
haya usado DoH. `posible` **no** debe mostrarse como detección confirmada.

| Ruta | Dónde | Niveles |
|---|---|---|
| `GET /api/sessions` | `items[].doh`: SNI (TLS o QUIC) de un resolutor conocido, con el servidor en el 443 | solo `posible` |
| `GET /api/sessions/{id}/http` | `exchanges[].doh`: petición HTTP en claro | `observado` si declara `application/dns-message`; `posible` por ruta `/dns-query` o `application/dns-json` |
| `GET /api/http` | `items[].doh` | igual; solo mira los puertos habituales de HTTP |

No genera alertas ni puntaje, y no va en los exportados.
