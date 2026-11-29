# Documentación de `backend/domain/analysis/tests`

Texto completo movido desde el código. En los `.py` quedan solo comentarios cortos.


## convo.py


### Funciones y clases


**`conversation`**: turns: [('c'|'s', bytes), ...] en orden. Devuelve [bytes de frame]. Los datos se parten en segmentos de `mss`.


## test_case_timeline.py

Cronología del caso: unión de alertas, DNS sospechoso, sesiones marcadas e IOC, en orden cronológico.


## test_direction.py

Incluye quién es el servidor con dos puertos >= 1024 (puerto conocido en cada extremo, ambos, ninguno, con y sin
SYN, UDP, IPv6, interno-interno y externo-externo). La orientación se mira en los servicios de `build_hosts`,
porque entre dos extremos del mismo tipo la etiqueta de dirección no la distingue. En Acceso remoto se comprueba
que un puerto de origen igual al de un servicio no liste la sesión y que cada fila no se contradiga.

### Notas del código

- `test_los_rangos_de_documentacion_cuentan_como_privados`: Python trata 203.0.113.0/24 (TEST-NET) como no enrutable: la vista de equipos hace lo mismo
- `test_origen_invertido_por_captura_a_mitad_de_conversacion`: el primer paquete visto es la RESPUESTA del servidor: la dirección sigue siendo cliente -> servidor


## test_dns_log.py

Tests de backend/domain/analysis/dns_log.py y de NameBook.dns_log (relleno desde paquetes UDP con puerto 53).


## test_host_roles.py

Perfil de host: roles inferidos solo de lo observado (cliente DNS, servidor web, emisor de escaneos, top talker).


## test_hosts.py


### Funciones y clases


**`test_sesion_invertida_no_etiqueta_al_cliente`**: Captura a mitad: el 'origen' es el servidor 443. El nombre y el servicio van a SU lado, no al cliente.


### Notas del código

- `test_nombre_de_respaldo_por_dns_de_la_ip`: best_name(s) usa DNS del destino: ambos puertos altos y ambos internos -> destino es servidor


## test_http.py

Tests de backend/domain/analysis/http.py: HTTP/1.x en claro, archivos y secretos (bytes armados a mano).


## test_mac_groups.py


### Notas del código

- `test_origen_invertido_cada_mac_sigue_a_su_ip`: el primer paquete visto es la respuesta del servidor: la MAC de origen es la del servidor


## test_names.py

Tests de backend/domain/analysis/names.py: nombres de sitio desde DNS y SNI (paquetes armados con dpkt/bytes, sin red).


## test_session_span.py

Relectura acotada de sesiones, en pcap (micro y nanosegundos) y pcapng de más de `3 * INDEX_STEP` paquetes.
Cuánto se lee se observa en el borde de archivo (bytes leídos por `reader`, con `open` envuelto), sin tiempos.
Los resultados se comparan con filtrar el archivo completo, también con el índice de posiciones desalojado.


## test_stream.py

Tests de backend/domain/analysis/stream.py (follow stream) y analyzer.session_stream. Paquetes armados con dpkt.


## test_tls.py

Tests de backend/domain/analysis/tls.py: ClientHello/JA4, ServerHello, certificados X.509 y analyze_tls.


### Notas del código

- `test_client_hello_truncado_en_las_extensiones_es_incompleto`: cortamos el registro justo dentro del bloque de extensiones y ajustamos el largo del registro

## test_beacon.py

Tests de `beacon.py` con capturas armadas con dpkt y valores calculados a mano: qué cuenta como evento (TCP y
UDP, sentido contrario ignorado, IP normalizadas), pocos datos y mediana cero, `at_alert` frente a la evidencia
del detector (incluida su ventana de 200), topes (`MAX_EVENTS` y `MAX_PACKETS` se achican con `monkeypatch`
donde generar el caso real no aporta) y alertas inservibles.

## test_analytics.py

Agregados de `analytics.py` con sesiones armadas a mano y valores calculados a mano (vacío, topes, bordes de
tramos, instantes no finitos). Los bytes por sentido se prueban con pcap reales (IPv4, IPv6 e iniciada desde
afuera). Un test fija `src_bytes` a mano para comprobar que no altera igualdad, `repr` ni el JSON exportado.

## test_network.py

`network.py` con sesiones armadas a mano: agregación, orientación corregida, alertas ligadas, topes y `others`,
reparto de la serie sin perder bytes e instantes no finitos.

## test_progreso.py

Avisos de avance de `analyze`: frecuencia, total final y corte cuando el aviso lanza.

## test_triage.py y test_lateral.py

Valores a mano: pesos, correspondencia alerta-conversación (y lo que NO debe atribuirse), bordes de las señales,
orden estable, topes del grafo y captura empezada a mitad.
