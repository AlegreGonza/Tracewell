# Documentación de `backend/domain/protocols`

Lógica pura. Integrados: `linklayer.link_view` (enlaces no Ethernet), `dns_tcp` y `quic` (desde
`analysis/names.py`) y `doh` (sesiones y HTTP). La captura es hostil: todo tiene tope y lo cortado o malformado no lanza.

## linklayer.py

- `network_layer(data, linktype)`: Ethernet (1), loopback NULL (0) y LOOP (108), IP crudo (101, 12, 14), IPv4
  (228), IPv6 (229), Linux cooked SLL (113) y SLL2 (276). Salta VLAN/QinQ (0x8100, 0x88A8, 0x9100), hasta
  `MAX_VLAN_TAGS`. Formatos: <https://www.tcpdump.org/linktypes.html>.
- `link_view(pkt, linktype)`: trama Ethernet equivalente, para reutilizar los parsers; en Ethernet devuelve el
  mismo paquete. Sin MAC real se usa difusión (`hosts` la descarta). Un enlace ilegible da `b""` (se cuenta como
  dañado) y un protocolo que no es ethertype queda como no IP.

Límite: los túneles (GRE, VXLAN, IP-in-IP y otros) no se abren; se ve el flujo exterior.

## dns_tcp.py

`DnsTcp.add(segmento)` (el `Segment` de `artifacts.tcp`, cuyo `TcpStream` reordena) entrega los mensajes DNS
completos del puerto 53, sin el prefijo de largo. Un hueco, un segmento recortado, una cabecera inverosímil o la
falta de memoria abandonan ese sentido hasta un SYN nuevo (`desynced`): no se intenta realinear. Por eso una
captura empezada a mitad de un mensaje pierde esa conexión.

## quic.py

SNI, primer ALPN y JA4 (`q...`) de los paquetes **Initial del cliente** en QUIC v1 (RFC 9001) y v2 (RFC 9369).
Las claves Initial son públicas (salen del DCID). Arma el ClientHello repartido en varios frames o paquetes.

- AES (máscara de cabecera y AES-128-GCM) solo con la librería `cryptography` (50.0.2, fijada en los locks; se
  importa recién ante el primer candidato). Sin ella el estado es `sin_criptografia`: no se descifra nada.
- `NameCollector` solo le pasa datagramas UDP de 1200 bytes o más (RFC 9000 §14.1) con cabecera larga, en
  cualquier puerto. El resultado queda en `NameBook.quic` y el SNI en `NameBook.sni` (tope `MAX_NAMES`).
  Un cliente que no respete el mínimo no se lee.
- Hostil: las claves Initial son públicas, así que se pueden fabricar paquetes válidos. El costo es lineal por
  paquete: `MAX_ATTEMPTS` por flujo, pero un flujo nuevo por paquete obliga a intentar descifrar cada uno.
- La derivación de claves compone HKDF-SHA256 con `hmac` de la biblioteca estándar, verificada con el
  apéndice A.1 de ambos RFC. La eliminación de la protección se prueba con los vectores A.2, con un doble que
  responde la entrada y salida AES publicadas. Con la librería real, esos vectores también dan el SNI.
- No cubre: respuestas del servidor, borradores, Version Negotiation, número de paquete reconstruido
  (alcanza para los Initial) ni 0-RTT.

## doh.py

`observado` solo si una petición HTTP legible declara `application/dns-message`. Un SNI conocido en el 443 es
`posible`: ese servidor puede atender otra cosa y el contenido va cifrado. No se decide por IP, tamaños ni
tiempos. DoH en un servidor propio o con ECH no se detecta. En las sesiones el indicio sale solo del SNI de esa
sesión (nunca del DNS ni de la IP).

`KNOWN_HOSTS` es corta y escrita a mano. Contraste del 2026-11-28 (se buscó el nombre en el texto publicado):

| Fuente | Nombres |
|---|---|
| Documentación del proveedor | `cloudflare-dns.com`, `one.one.one.one`, `security.` y `family.cloudflare-dns.com` (developers.cloudflare.com/1.1.1.1); `dns.google` (developers.google.com/speed/public-dns/docs/doh); `dns`, `dns10`, `dns11` y `dns12.quad9.net` (docs.quad9.net/services); `dns`, `family` y `unfiltered.adguard-dns.com` (adguard-dns.io/en/public-dns.html) |
| Código de navegadores | `chrome.cloudflare-dns.com`, `doh.opendns.com`, `doh.familyshield.opendns.com`, `doh.cleanbrowsing.org` (Chromium, `doh_provider_entry.cc`); `mozilla.cloudflare-dns.com` (Firefox, `StaticPrefList.yaml`) |
| Solo mención | `dns.nextdns.io` (código del cliente oficial de NextDNS; URL DoH en la base de conocimiento de AdGuard) |

**Sin contrastar:** las páginas de Cisco/OpenDNS (403 o 404) y de CleanBrowsing (sin los nombres en el texto), y el
sufijo personal `*.dns.nextdns.io`.

## JA4: licencia y fuente

Fuente: <https://github.com/FoxIO-LLC/ja4> (`technical_details/JA4.md`, `LICENSE-JA4`, README «Licensing»),
revisada el 2026-11-28.

- **JA4 (cliente TLS, incluido el de QUIC): BSD 3-Clause**, «Copyright (c) 2026 FoxIO»; FoxIO declara no tener
  reclamos de patente sobre él. Es lo único que implementa Tracewell (`analysis/tls.py`, a mano).
- **El resto de JA4+** (JA4S, JA4H, JA4L, JA4X, JA4SSH, JA4T y demás): FoxIO License 1.1, solo uso no
  comercial y con patentes en trámite. No es compatible con redistribuirlo bajo la licencia de Tracewell: no
  implementarlo sin una decisión del dueño.

El ejemplo completo de la especificación coincide en las tres partes, también con GREASE entre los algoritmos de
firma (`tests/test_ja4_spec.py`). El texto de la licencia está en `LICENSE-JA4` (raíz).
