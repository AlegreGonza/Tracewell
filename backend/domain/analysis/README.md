# Documentación de `backend/domain/analysis`

Texto completo movido desde el código. En los `.py` quedan solo comentarios cortos.


## Topes ante pcaps hostiles

Un pcap puede venir armado para agotar memoria o CPU. Cuando un tope se alcanza el resultado se marca como
parcial y nunca falla. Los valores son generosos (no cortan capturas legítimas).

| Constante | Valor | Qué acota y cómo se marca |
|---|---|---|
| `stream.MAX_BYTES` | 1 000 000 | Datos reconstruidos por sesión (ambos sentidos): `Stream.truncated` / `RawDirections.truncated` |
| `stream.MAX_PACKETS` | 50 000 | Paquetes leídos por sesión: igual que arriba |
| `stream.MAX_GAP` | 1 000 000 | Salto de secuencia que se toma como otra conexión (no se acumulan huecos enormes) |
| `http_scan.MAX_SESSIONS` / `MAX_BYTES` / `MAX_EXCHANGES` | 200 / 50 000 000 / 500 | Total de la pasada: `capped` (también si alguna sesión se recortó por el stream) |
| `http.MAX_BODY` | 50 000 000 | Cuerpo retenido por mensaje: `complete = False` |
| `http.MAX_MESSAGES` | 500 | Mensajes por sentido: el último intercambio lleva `truncated = True` |
| `http.MAX_HEAD` / `MAX_HEADERS` | 65 536 / 200 | Cabecera de un mensaje: si no cierra en `MAX_HEAD` ya no se toma como HTTP; sobrantes se ignoran |
| `http.MAX_CHUNK_DIGITS` | 8 | Dígitos hex del tamaño de un chunk; un chunk con signo, `0x`, `_` o más dígitos corta el cuerpo (incompleto) |
| `http.MAX_LENGTH_DIGITS` | 12 | Dígitos de `Content-Length` (los no ASCII o más largos se ignoran) |
| `tls.MAX_RECORDS` / `MAX_TLS_BYTES` | 1 000 / 4 000 000 | Registros y bytes del flujo que se examinan (el handshake va al inicio) |
| `tls.MAX_CERT_NAMES` | 20 | Nombres alternativos por certificado (y 5 certificados por cadena) |
| `dns_log.MAX_ENTRIES` / `names.MAX_NAMES` | 20 000 / 100 000 | Filas y nombres: `dns_log.dropped` cuenta lo que no entró |

Notas:
- No hay descompresión (gzip/deflate) en el análisis: el cuerpo se guarda y se hashea tal cual viaja, así que
  no existe bomba de descompresión. Si algún día se agrega, debe usar `zlib.decompressobj().decompress(data,
  max_length)` con un tope en bytes y marcar el resultado como truncado.
- Los punteros de compresión de DNS en bucle los corta `dpkt` (`UnpackError`); se captura en `dns_log` y `names`.
- Los parsers de TLS y DER validan cada largo contra el buffer: un largo mentiroso corta, no desborda.

### Fuzz

- `tests/test_fuzz.py` (en la suite): muta y trunca entradas de http, tls, dns y stream con
  `random.Random(semilla)` y semillas fijas (1, 2, 3); falla si algo lanza o una entrada tarda más de 2 s.
  Corre en menos de 2 s. Incluye regresiones: chunk negativo (retrocedía), `Content-Length` no ASCII o
  gigante, destino `//[x` (`urlsplit` lanzaba), cabeceras enormes y puntero DNS en bucle.
- `tests/test_fuzz_file.py` + `tests/fuzz_file_support.py`: fuzz a nivel de ARCHIVO (en la suite, ~25 s, semillas
  fijas). Arma pcap (LE, BE, nanosegundos), pcapng, `samples/demo.pcap` y uno de 9000 paquetes (cruza los puntos
  del índice de offsets), y los pasa por `analyze()` completo (lector, agrupador, reglas, nombres) y por las
  consultas posteriores (`session_packets`, `session_stream`, `packet_detail`). Muta: truncado en cada byte de las
  cabeceras y al azar, cada byte de las cabeceras con 0x00/0xFF/0x7F/0x80, campos mentirosos (`incl_len`,
  `linktype`, `snaplen`, longitud de bloque de pcapng) y mutaciones al azar. Solo se aceptan `PcapError` y
  `UnsupportedLinktype` (la API los traduce a 422); cualquier otra excepción, o tardar más de 5 s, falla. Cada
  entrada va a un archivo NUEVO: la caché del lector se indexa por (ruta, tamaño, mtime) y reescribir la misma
  ruta con igual tamaño dentro del mismo tick del reloj la confundiría.
- `tests/fuzz_atheris_file.py` (opcional): el mismo camino con atheris. `--dump-seeds <carpeta>` deja las semillas
  como corpus inicial; luego `python -m backend.domain.analysis.tests.fuzz_atheris_file <carpeta> -max_total_time=300`.
  atheris no está instalado en la `.venv` y no se corrió.
- `tests/fuzz_atheris.py` (opcional, fuera de la suite: no empieza con `test_`): harness de cobertura guiada.
  Requiere `pip install atheris` y se corre desde la raíz del repo con
  `python -m backend.domain.analysis.tests.fuzz_atheris -max_total_time=60`. Hypothesis no está instalada,
  por eso la suite usa fuzz con semilla propia, sin dependencias nuevas.


## analyzer.py

Orquestador: lee un pcap, agrupa sesiones y evalúa reglas.

Por qué vive en `core` y no en `api`: es lógica de negocio ("qué significa
analizar una captura"). Si la dejáramos en la API, una CLI o la ventana de
escritorio tendrían que duplicarla o levantar un servidor para usarla.


### Funciones y clases


**`analyze`**: Una sola pasada en streaming sobre el archivo: cada paquete se lee una vez, su capa IP se decodifica una vez (`parse_ip`) y alimenta sesiones (`SessionGrouper`), reglas (`RuleRunner`), nombres de sitio y línea de tiempo. La memoria no crece con el archivo. De paso deja listo el índice de posiciones de `get_packet`.


**`analyze(path, rules, progress=None)`** (avance): `progress(paquetes, bytes_leídos)` se llama cada `PROGRESS_EVERY` paquetes (el primero antes de procesar nada) y una vez al final con el total, ya armado el `Analysis`; si lanza, la lectura se corta (o no se entrega nada). `check_capture` valida cabecera y tipo de enlace sin recorrer el archivo.


**`session_packets`**: Paquetes de una sesión, paginados -> (lista de PacketSummary, hay_más). No guardamos los paquetes de cada sesión: `session_scan.py` guarda solo un resumen compacto (índice, ts, largos: ~24 B por paquete) de las últimas 4 sesiones consultadas y reanuda la lectura donde quedó, así las páginas siguientes no releen el pcap. Con una sesión de más de 500.000 paquetes se vuelve a releer su tramo (sin guardar). Si el archivo cambia (tamaño o fecha), el escaneo se descarta.


**`session_stream`**: Conversación de una sesión TCP, reconstruida releyendo el archivo (como `session_packets`). IndexError si la sesión no existe; ValueError si no es TCP (los otros protocolos no tienen "conversación").


**`keyed_packets`** (relectura acotada): único camino para volver a buscar paquetes de sesiones; lo usan `packets_of_sessions` (explicación, HTTP, TLS, descarga de cuerpo, export pcap), `session_stream`, la página sin escaneo y `scan_http`; `SessionScan` usa el mismo tramo. `analyze` anota en cada sesión el nº de su primer y último paquete, y la relectura salta con `iter_span` (`pcap/reader.py`) desde el punto de reanudación anterior al primero y corta en el último (con varias sesiones: del menor primero al mayor último). Se lee el archivo entero si alguna sesión no tiene esos números (`group_packets`) o si el archivo ya no coincide en tamaño y fecha con el analizado. Límite: el costo depende del tramo, no de la cantidad de paquetes de la sesión; una que cruza toda la captura se sigue leyendo entera.


### Notas del código

- `Analysis`: paquetes y bytes por intervalo (None si la captura no tiene paquetes)


## case_timeline.py

Cronología del caso: alertas, DNS sospechoso, sesiones marcadas e IOC, juntos y en orden de tiempo.

Es una vista NUEVA, distinta del gráfico de paquetes por intervalo (`timeline.py`): acá cada fila es un hecho
que un analista cuenta en un ticket («a las 10:03 el equipo X consultó este dominio raro; a las 10:04 saltó
la alerta de beaconing; la sesión 12 coincide con un IOC»). Con `host` se limita a un equipo.

Funciones puras: reciben lo ya calculado (alertas, filas de DNS, sesiones, notas, coincidencias de IOC).
La hora es la del PRIMER paquete de cada hecho (UTC, epoch); a igual hora conserva este orden de clase:
alerta, IOC, DNS, sesión marcada.


### Funciones y clases


**`_dns_events`**: Solo las consultas con pistas (nombre aleatorio, NXDOMAIN, TTL bajo...): el resto es ruido en un caso.


**`build_case_timeline`**: Hechos del caso en orden cronológico. `host` limita a los que involucran esa IP (ValueError si no es una IP); `limit` acota cuántos se devuelven (los más antiguos) y `truncated` avisa si había más.


## direction.py

Dirección de una sesión respecto de TU red: ¿quién habló con quién, adentro o afuera?

Etiquetas: «Interno→Externo» (salida a internet), «Externo→Interno» (algo de afuera le habló a un equipo tuyo),
«Interno→Interno (lateral)» (entre equipos de la red local, donde se mueve un atacante ya adentro) y
«Externo→Externo» (ninguno de los dos extremos es de la red local: tráfico que pasó por la captura, un tránsito).
Si un extremo es multicast se etiqueta aparte («Multicast»): no es ni adentro ni afuera.

La flecha va del CLIENTE al SERVIDOR, no del primer paquete visto: si la captura empezó a mitad de la
conversación el «origen» de la sesión puede estar invertido, y se corrige con la misma regla que usa la vista
de equipos (`hosts._server_is_src`: puertos, SYN y, si no alcanzan, estar afuera de la red). Es una pista, no una prueba: «interno»
significa dirección privada (RFC 1918, ULA, link-local, loopback); no se conoce la topología real.


## dns_log.py

Tabla de DNS: qué nombres se consultaron, cuántas veces, qué respondieron y qué salió mal.

Es el equivalente simple del `dns.log` de Zeek (o de filtrar `dns` en Wireshark): una fila por nombre y
tipo de consulta (A, AAAA, MX...). Sirve para ver de un vistazo a qué se conectó un equipo, qué nombres
NO existen (NXDOMAIN) y qué nombres parecen generados al azar.

Límites (conscientes): una fila por (nombre, tipo) con topes (`MAX_ENTRIES`, listas cortas) para acotar la
memoria; DNS sobre UDP y TCP (`protocols/dns_tcp.py`); DoH y DoT no se ven aquí.


### Funciones y clases


**`_rr_answers`**: Direcciones y CNAME de un registro de respuesta; los de largo inválido (paquete raro o hostil) se ignoran.


### Notas del código

- `<módulo>`: bits por carácter del primer label a partir de los cuales "parece aleatorio"


## explain.py

«¿Qué pasó en esta sesión?» explicado en palabras simples, más un diagrama paso a paso de la conexión.

Es la parte didáctica: lo que un analista experto "lee" de los paquetes (el saludo de 3 pasos, un RST, un
keep-alive) escrito como frases, y la conversación dibujada como el «Flow Graph» de Wireshark.

Todo sale de las BANDERAS y los tamaños de los paquetes de la sesión; no se interpreta el contenido
(salvo reconocer HTTP o TLS por los primeros bytes). Las frases son orientativas: describen lo que se ve
en la captura, no prueban intenciones.


### Funciones y clases


**`_labels`**: (origen, destino) con el nombre del sitio pegado al SERVIDOR, que no siempre es el destino: si la captura empezó a mitad de la conversación el «origen» puede estar invertido.


**`_is_single_probe`**: Una sesión de pocos paquetes cuyo ÚNICO dato es 1 byte 00, sin saludo ni cierre: la forma de una sonda keep-alive.


**`explain_session`**: Resumen en frases y pasos de la conexión de `session`, a partir de SUS paquetes (en orden de captura).


## hosts.py

Vista por EQUIPO (IP) de una captura: quién es cada uno, con quién habla y cuánto.

Es la mirada que usan NetworkMiner o la pestaña "Conversaciones → IPv4" de Wireshark, pero resumida:
una fila por IP y un grafo "quién habla con quién". Todo sale de las sesiones ya calculadas, sin
volver a leer la captura.

Límites: se resume por SESIÓN (no por paquete); los bytes de una sesión cuentan para sus DOS extremos;
`MAX_PEERS` acota la memoria por equipo (un escaneo a miles de destinos no la hace crecer sin límite).


### Funciones y clases


**`_Acc.add`**: `service_port` y `name` solo llegan si este equipo es el SERVIDOR de la sesión; `client_service`, si es el CLIENTE.


**`_server_is_src`**: ¿El servidor es el extremo de ORIGEN? El "origen" es quien mandó el primer paquete VISTO: si la captura empezó a mitad de la conversación está al revés. La usan la columna de dirección (`direction.py`), Acceso remoto, la vista de equipos y `explain.py`. Se decide, en este orden:

1. Un puerto < 1024 contra uno >= 1024: el bajo es el servicio.
2. La sesión tiene algún SYN puro (`syn_packets`): solo lo manda quien abre, así que el servidor es el destino.
3. Un solo extremo usa un puerto de servicio alto (`HIGH_SERVICE_PORTS`: los >= 1024 de `pcap.layers.SERVICES` y de `WEB_PORTS`, más VNC 5900 y WinRM 5985/5986).
4. La red: si solo el origen está afuera de la red local, es el servidor; si no, lo es el destino.

Límites: `Session` no guarda quién mandó el SYN; si lo primero visto fue del servidor (restos de una conexión anterior con la misma 5-tupla, o paquetes desordenados) y después hay un SYN, queda al revés. Sin SYN, un cliente cuyo puerto efímero coincida con uno de la lista (NAT, sistemas viejos) puede tomarse como servidor. No se mira el SYN-ACK: entre dos equipos del mismo lado, con puertos desconocidos y empezando por el servidor, no hay cómo saberlo.


**`_host_mac`**: La MAC solo identifica al equipo si es de la red local y de UN equipo: se descartan las de grupo (multicast y broadcast, bit 0 del primer byte) y las de equipos remotos (serían la del router).


**`build_mac_groups`**: Agrupa los equipos por MAC: una fila por MAC con sus IP. Los grupos con varias IP van primero. Solo entran equipos de la red local con una MAC conocida; los demás no tienen MAC propia en la captura.


### Notas del código

- `Host`: Perfil: roles INFERIDOS de lo observado en esta captura (cliente DNS, servidor web, emisor de escaneos, top talker). Son pistas, no una auditoría: un equipo que no aparece no «no es» eso.
- `Host`: MAC más vista de este equipo (solo equipos de la red local: la MAC de un extremo remoto es la del router).
- `_to_host`: Un equipo de TU red no se llama como el sitio al que se conecta: el nombre es del servidor.
- `<módulo>`: destinos distintos que se recuerdan por equipo (después solo se cuenta)
- `<módulo>`: ...y solo si movieron al menos esta parte de los bytes de la captura
- `<módulo>`: acotada; se llama varias veces por sesión con pocas IP distintas
- `_Acc.__init__`: (protocolo, puerto) de los servicios a los que este equipo SE CONECTÓ


## http.py

Analizador de HTTP sin cifrar: qué pidió cada cliente y qué le respondieron, y los archivos que viajaron.

Trabaja sobre los bytes ya reconstruidos de cada sentido de una sesión TCP (`raw_directions`). Con HTTPS no
hay nada que leer: el contenido va cifrado.

Reglas de seguridad (a propósito):
- NUNCA se guardan valores de contraseñas ni tokens: de un formulario solo se informan los NOMBRES de los
  campos sensibles, y de una autenticación Basic solo el usuario.
- Los archivos extraídos se identifican por su huella SHA-256 y su tipo REAL (por los primeros bytes, no por
  la extensión). Si se descargan, es como `.bin`: son datos de la red y pueden ser malware.

Límites: HTTP/1.x (no HTTP/2); si faltan bytes en la captura, el intercambio se marca incompleto.


### Funciones y clases


**`_sensitive_fields`**: NOMBRES de campos con pinta de contraseña (en la URL o en un formulario). Los valores nunca se guardan.


**`_client_server`**: (bytes del cliente, bytes del servidor). El «origen» puede estar invertido si la captura empezó a mitad.


**`http_body`**: (cuerpo, nombre seguro) del archivo del intercambio `index`, o None si ese intercambio no tiene archivo.


### Notas del código

- `<módulo>`: Tipo real de un archivo según sus primeros bytes: (prefijo, descripción, ¿es ejecutable o peligroso?).
- `_messages`: ya no es HTTP (o se perdió el hilo): se corta en vez de inventar


## http_scan.py

Busca HTTP en TODA la captura (no solo en una sesión): una fila por petición, con su respuesta.

Para no leer el archivo una vez por sesión, se hace UNA pasada (del primer al último paquete de las
candidatas, ver `keyed_packets`) y se juntan los paquetes de las sesiones candidatas. Como no se puede saber si una sesión es HTTP sin mirarla, los candidatos son las de TCP a los
puertos habituales de HTTP; para otro puerto se abre la sesión y se lee ahí. Hay topes (sesiones, bytes,
intercambios) y se informa cuando se alcanzan.


## names.py

Nombre del sitio de cada sesión, sacado de la PROPIA captura (sin consultar a nadie).

Dos fuentes, ambas visibles en claro dentro de una captura:
- las respuestas DNS ("example.com" -> 93.184.216.34): sirven para ponerle nombre a una IP;
- el SNI del saludo TLS (ClientHello): el nombre que el cliente le pide al servidor
  al iniciar una conexión HTTPS, aunque el resto vaya cifrado.

Límites (conscientes): una IP compartida (CDN) puede tener varios nombres y se guarda el
PRIMERO visto; con ECH o DNS cifrado (DoH/DoT) el nombre no es visible; un ClientHello
partido en varios segmentos TCP puede perder el SNI (solo se mira el primer paquete).


### Funciones y clases


**`_l4_full`**: (protocolo, puerto origen, puerto destino, IP origen, IP destino, clave de sesión, payload) de un paquete TCP/UDP, o None.


### Notas del código

- `_first_host_name`: Si el paquete se cortó DENTRO del nombre, devolver el pedazo daría un sitio falso (y un IOC falso).


## owners.py

Quién es una IP, SIN salir a internet: un rol (tu red, multicast, servidor público…) y, para unos pocos
proveedores grandes, el dueño del rango.

La tabla de dueños es CHICA y a propósito conservadora: solo rangos que pertenecen a una empresa conocida.
Es una pista, no una prueba: una IP de Amazon o de Microsoft puede estar alquilada a cualquiera (la nube se
alquila), y los rangos cambian con el tiempo. Por eso la pantalla lo muestra como «rango de …», nunca como
un hecho, y un nombre sacado de la propia captura (DNS o TLS) siempre le gana.


## remote_access.py

Acceso remoto: quién se conecta a SSH, Telnet, SMB, RDP, WinRM o VNC, y cómo le fue.

Agrupa por servicio las sesiones TCP cuyo puerto de servicio es uno de la tabla. Es la lista que un analista
revisa primero ante un posible movimiento lateral o fuerza bruta: ¿quién entra a quién, cuántas veces
reintentó y cuántas conexiones se cortaron con RST?

Las señales salen solo de las banderas TCP que cuenta el agrupador (`syn_packets`, `rst_packets`) y son
pistas: un RST puede ser un puerto cerrado, un firewall o un corte normal de la aplicación; varios SYN
seguidos pueden ser un reintento por pérdida de paquetes y no un ataque.


### Funciones y clases


**`normalize_service`**: Nombre canónico del servicio (sin distinguir mayúsculas), None si no se pidió; UnknownService si no existe.


**`service_of`**: (servicio, puerto) si la sesión es TCP a un puerto de acceso remoto, o None. El puerto del origen solo cuenta si `_server_is_src` dice que el origen es el servidor (captura empezada a mitad), así un cliente con puerto efímero 3389 o 5900 no se lista; si no, vale el del destino, que nunca se descarta (un escaneo con puerto de origen 53 sigue apareciendo). La `direction` de cada fila sale de su propio `client_ip` y `server_ip`: en esos casos ambiguos puede diferir de la columna de Sesiones.


**`remote_access`**: Sesiones de acceso remoto agrupadas por servicio. El `id` de cada una es su posición en `sessions` (el mismo id que usa el resto de la API). `service` limita a un servicio (UnknownService si no existe).


### Notas del código

- `<módulo>`: sesiones que se detallan por servicio (el resumen cuenta todas)


## stream.py

Reconstruye lo que se dijo en una sesión TCP ("Follow TCP Stream" de Wireshark).

Junta los datos de cada sentido en orden de número de secuencia, descarta
retransmisiones y marca los huecos (bytes que faltan en la captura). Con protocolos en
claro (FTP, HTTP, Telnet, SMTP) se lee la conversación entera; con TLS el contenido va
cifrado y solo se informa eso.

Límites (conscientes): se leen como máximo `MAX_BYTES` de datos y `MAX_PACKETS` paquetes;
un segmento que llega desordenado después de un hueco se muestra tal como llegó.


### Funciones y clases


**`_emit`**: Agrega datos: si el bloque anterior es del mismo sentido, se une (una conversación se lee por turnos).


**`raw_directions`**: Los bytes de cada sentido por separado y sin recortar (los analizadores de protocolo los necesitan enteros: una cabecera HTTP o un certificado TLS no se puede leer a pedazos).


### Notas del código

- `<módulo>`: un salto de secuencia mayor se toma como una conexión distinta, no como un hueco
- `Stream`: el primer dato parece un registro TLS: el contenido no se puede leer
- `RawDirections`: faltan bytes en la captura: lo reconstruido puede estar incompleto


## timeline.py

Tráfico a lo largo del tiempo: paquetes y bytes por intervalo, para dibujar un gráfico.

Sirve para ver de un vistazo picos, silencios y ritmos regulares (lo que delata un
beaconing). Solo usa el instante y el largo de cada paquete: no decodifica nada.

Memoria acotada: se agrupa por intervalos de `g` segundos y, si hay demasiados, `g` se
duplica y se fusionan; al final se reagrupa a lo sumo en `MAX_BINS` barras.


### Notas del código

- `<módulo>`: intervalos finos que se guardan antes de volverlos más gruesos


## tls.py

TLS sin descifrar: la huella JA4 del cliente, la versión negociada y el certificado del servidor.

Con TLS el contenido va cifrado, pero el SALUDO inicial viaja en claro y dice mucho:
- el ClientHello trae la lista de cifrados y extensiones del cliente: de ahí sale la huella **JA4**, una
  «firma» de cómo se presenta el programa (dos programas distintos casi nunca dan la misma);
- el ServerHello dice qué versión y cifrado se acordaron;
- en TLS 1.2 (y anteriores) el servidor manda su certificado en claro. En **TLS 1.3 el certificado va
  cifrado** y no se puede ver: la interfaz lo explica.

JA4 sigue la especificación pública de FoxIO (BSD-3). Se implementa a mano, sin dependencias: ver las pruebas
contra la implementación de referencia en docs/decisiones.md. Licencia BSD 3-Clause: `LICENSE-JA4`.

Límites: solo TCP (no QUIC); un saludo partido en segmentos se reconstruye con la sesión; la lectura de
certificados es mínima (sujeto, emisor, validez, nombres alternativos y huella) y nunca lanza.


### Funciones y clases


**`_is_grease`**: Valores «GREASE» (0x0a0a, 0x1a1a... 0xfafa): relleno que los clientes meten a propósito; JA4 los ignora.


**`_handshakes`**: Mensajes de handshake (tipo, cuerpo) de los registros 0x16 del flujo, ya unidos (un mensaje puede ocupar varios).


**`ja4`**: Huella JA4 del cliente: `t13d1516h2_<12>_<12>` (protocolo, versión, ¿nombre?, nº cifrados, nº extensiones, ALPN).


**`_name_attr`**: Valor del atributo `oid` (por ejemplo CN) dentro de un Name (SEQUENCE de SET de SEQUENCE{OID, valor}).


### Notas del código

- `ClientHello`: el saludo llegó entero: sin esto la huella JA4 sería incorrecta
- `ServerHello`: el NEGOCIADO (en TLS 1.3 sale de la extensión supported_versions)


## wireshark_filter.py

Filtros de visualización de Wireshark para una sesión, una IP o una alerta.

Es la «llave» para pasar de Tracewell a Wireshark: el analista copia el filtro, abre el `.pcap` y ve los
mismos paquetes. Funciones puras (sin I/O): reciben datos simples y devuelven texto.

Todo lo que viene del tráfico (nombres DNS, por ejemplo) se escapa antes de ir entre comillas: un nombre
hostil no puede cerrar la cadena y agregar condiciones al filtro.


### Funciones y clases


**`_quote`**: Cadena entre comillas para Wireshark: se escapan la barra y la comilla, y se descartan los controles.


**`alert_filter`**: Filtro de una alerta, derivado de su evidencia. Sin evidencia útil devuelve los dos extremos; con ella lo afina: nombre DNS (`dns.qry.name`), puertos de un escaneo, puerto de destino o la víctima de una inundación. Es una pista para llegar a los paquetes: el analista puede ampliarlo o recortarlo en Wireshark.

## tls.py y las reglas de amenazas

`domain/rules/threat_detectors.py` reutiliza los parsers de `tls.py` en una sola pasada por paquete, sin
reconstruir flujos: `parse_client_hello` + `ja4` (regla `malicious_ja4`), `parse_server_hello` (descarta TLS 1.3, donde
el certificado va cifrado) y `parse_certificates` + `parse_certificate` (regla `tls_certificate`: `self_signed` y
`not_after` frente a la hora de la captura). Los topes de este módulo (`MAX_RECORDS`, `MAX_TLS_BYTES`) siguen
valiendo; el detector suma los suyos (12 segmentos y 64 KiB por flujo). Los mismos parsers siguen alimentando
la vista de sesión TLS (`analyze_tls`), así que un cambio de formato aquí afecta a ambos. Detalles de umbrales,
evidencia y falsos positivos en `backend/domain/rules/README.md`.

## beacon.py

Ritmo de las conversaciones de una alerta de beaconing, calculado solo a pedido (`analyze_beacon`).

- **Evento:** el mismo que cuenta `BeaconingDetector` (SYN puro o datagrama UDP, sin los puertos ignorados ni lo
  que permite la regla), de `src` a `dst:port` y solo en ese sentido, en todas las sesiones que correspondan,
  aunque las haya iniciado el otro extremo. Las IP se comparan normalizadas.
- Se reutilizan la ventana, la mediana/MAD y el criterio de regularidad del detector, con la regla de la alerta.
- `at_alert` repite los eventos en orden de captura con la ventana del detector. No aplica la supresión por
  protocolo (`max_pairs_per_port`), que mira a otros pares: la alerta consultada ya la superó.
- `times` no se reordena: con marcas de tiempo desordenadas puede haber intervalos negativos, como en el detector.
- **Topes:** `MAX_EVENTS` (1000) eventos analizados; `MAX_SESSIONS` (200) ids devueltos (los eventos salen de
  todas las que coinciden); `MAX_PACKETS` (500.000) paquetes de esas conversaciones. Pasado el tope de eventos
  solo se sigue leyendo mientras falte `at_alert`. La relectura recorre el tramo del archivo que las cubre.
- Las estadísticas y `regular` se refieren a los eventos analizados: con `truncated` no son los de toda la captura.
- `truncated` también si el análisis alcanzó el tope de sesiones: pueden faltar conversaciones y sus eventos.

En `case_timeline.py`, los eventos de alerta llevan `id`: la posición en la lista de alertas recibida, antes de
filtrar por equipo y ordenar.

## analytics.py

Agregados de la pantalla «Análisis de datos» (`build_analytics`), solo con lo que el análisis ya tiene en memoria:
sesiones, tabla DNS y alertas. El contrato (campos, topes y tramos) está en `backend/api/README.md`.

- «Externo» es el criterio de los detectores (`_is_external`: IP global y no multicast). «Local» en el mapa de
  calor es lo que no es externo ni multicast: incluye CGNAT, loopback y la difusión `255.255.255.255`.
- Los bytes por sentido salen de `Session.src_bytes` (los que envió el origen); el resto es `bytes - src_bytes`.
- El puerto es `dst_port`, el destino del primer paquete visto: si la captura empezó a mitad de una conexión
  puede ser el puerto efímero del cliente. `service` sale de `pcap.layers.SERVICES` (por número, sin protocolo).
- Los instantes no finitos se descartan de los tramos y las duraciones.
- Pasadas lineales sobre las sesiones; la clasificación de IP usa una caché acotada (65 536).

## network.py

Flujos, serie de bytes y puntos por sesión (`build_network`, `GET /api/network`; contrato en
`backend/api/README.md`).

- Cliente y servidor salen de `hosts._server_is_src` (con sus límites); `sent` se invierte junto con ellos.
- Las alertas se ligan con el índice de `triage.py` (mismos límites: sin puerto en la evidencia no se liga).
- «Externo», los tramos y su tope son los de `analytics.py`.
- La serie es una aproximación: cada sesión reparte sus bytes en partes iguales por segundo de su duración
  (con enteros y sin perder bytes). No es el instante real de cada paquete.
- `encrypted_by_port` es una convención por puerto (`_ENCRYPTED`): puede ir otra cosa en ese puerto, y
  STARTTLS (por ejemplo 587) cuenta como no cifrado.
- Pasadas lineales sobre las sesiones; los topes usan `heapq`. La serie cuesta lo mismo por sesión cubra 1 o 48
  tramos: anota los bordes y un arreglo de diferencias y redondea el acumulado al final. Con 300.000 sesiones
  sintéticas el endpoint tardó 3 a 8 s según el caso y la carga de la máquina (antes, con todas cubriendo la captura
  entera, 13,6 s).

## triage.py

`rank_conversations(sessions, alerts, rules, ioc_hits, limit, truncated)`: puntaje explicable. Pocas señales,
todas sobre datos que el análisis ya tiene.

- **`external_upload` (20):** exactamente un extremo global; el otro envió al menos 10 000 000 bytes y 5 veces lo
  recibido (mismos umbrales que `large_upload`, pero por conversación y contando cabeceras).
- **`remote_access_external` (15):** TCP a un puerto de `remote_access.REMOTE_PORTS` con cliente global y
  servidor interno. Incluye intentos sin respuesta: no indica que haya iniciado sesión. Usa
  `lateral.oriented` (solo puertos de `REMOTE_PORTS`), la misma que el grafo interno y Acceso remoto: el puerto
  de origen solo cuenta si `_server_is_src` (puertos, SYN, red) dice que el origen es el servidor.
- **`ioc` (40):** el mismo cruce que usa el informe (`_ioc_by_session`).
- **Sin señal de RST o reintentos:** por conversación el RST es un cierre habitual y los SYN reenviados suelen
  ser un servicio caído; sumarían ruido. Los patrones masivos ya llegan como alertas (escaneo, SYN flood).
- Una subida o un acceso que además disparó una alerta suma las dos partes; cada una se ve en `parts`.

**Correspondencia alerta-conversación** (una alerta no tiene `session_id`; hay que cumplir todo):

1. Equipos: cliente = `alert.src_ip`; servidor = `alert.dst_ip` o los de `sample_hosts` / `first_destination`.
   La sesión puede estar vista al revés (habló primero el servidor): se compara el puerto del lado servidor.
2. Puerto del lado servidor: `destination_port`, `port`, `server_port`, `sample_ports` o `ports`. En las reglas
   DNS es el 53; ICMP no tiene. Sin puerto, la alerta no se atribuye a nada.
3. Protocolo: el del detector; en beaconing y reglas de usuario, el de la evidencia (si dice `any`, TCP o UDP).
4. Momento: si la dispara un paquete (FTP, DNS sospechoso, resolver raro, JA4, certificado, User-Agent), la
   sesión que contiene `first_ts`. En escaneo, barrido, SMB lateral y DGA, las que tocan
   `[first_ts, first_ts + window_seconds]`. En el resto, las que no terminaron antes de `first_ts`.

Límites: `sample_ports` y `sample_hosts` son muestras (hasta 20 y 10-20), lo que quede fuera no suma; en SYN
flood solo se atribuye al origen que nombra la alerta; en subidas grandes, las sesiones que sumaron al umbral y
terminaron antes de la alerta no suman; en patrones sin ventana, una conversación posterior legítima entre los
mismos equipos y puerto también suma. Varias alertas de una regla suman una vez.

Costo: las alertas se indexan por (cliente, servidor, puerto) y se cuentan con búsqueda binaria; las partes se
arman solo para las `limit` devueltas (`heapq.nsmallest`). Medido con 500 000 sesiones sintéticas (mejor de 3,
una máquina): sin señales 0,17 s; todas con puntaje e IP distintas 3,9 s y pico 11 MB; 20 000 alertas sobre un
par 1,4 s. Con una lista de indicadores que coincide con todas, `_ioc_by_session` (que ya existía) agregó 6,8 s.

## lateral.py

`lateral_graph(sessions, truncated)`: aristas TCP entre dos equipos internos (privados o link-local; sin
multicast, loopback, 0.0.0.0 ni 255.255.255.255) a 445/139, 3389, 5985/5986, 22 y 389/636.

- `oriented` es la única regla de orientación (la usan el grafo, el puntaje y Acceso remoto): el puerto de la
  lista en el origen solo cuenta si `hosts._server_is_src` dice que el origen es el servidor (puerto < 1024, SYN,
  puerto de servicio alto, red); si no, vale el puerto de destino. Un SYN desde un cliente con puerto de origen
  3389 o 5985 no lo vuelve servidor. Valen los límites de `_server_is_src`.
- Se cuentan intentos, respondidos o no: un escaneo al 445 también dibuja aristas.
- `first_ts` es la primera conexión **observada** en esta captura: no prueba el primer salto.
- Topes `MAX_EDGES` (500) y `MAX_NODES` (200): quedan las aristas más tempranas; una que no entra por nodos se
  omite y las siguientes entre nodos ya presentes sí entran.
- Con 500 000 aristas distintas: 3,8 s y pico 122 MB; sin candidatas, 0,07 s.
- La broadcast dirigida de una subred no se reconoce sin la máscara (TCP no la usa).
