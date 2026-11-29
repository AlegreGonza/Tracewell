# `backend/domain/enrichment`

ASN, país y organización de una IP pública a partir de un archivo **local que aporta el usuario**. Tracewell
no incluye ni descarga ninguna base y este módulo no abre la red ni lanza procesos (hay un test con
`sys.addaudithook`). Sin archivo la función está apagada. En la API: `/api/ip-database` (contrato en `backend/api/README.md`).
`attribution(db, nombre)` devuelve la atribución a DB-IP si el nombre contiene `dbip` o el archivo es CSV de 3 o
4 columnas: puede atribuir de más a un CSV propio, nunca se decide mirando el contenido.

```python
db = load_database(path)       # None si path es None o ""; IpDatabaseError si el archivo no sirve
info = lookup(db, "8.8.8.8")   # IpInfo(asn, country, org) o None; db puede ser None
```

## Formatos

CSV o TSV UTF-8, **ya descomprimido**, sin encabezado. El separador (tabulador o coma) y la cantidad de
columnas salen de la primera línea y valen para todo el archivo. Dentro de cada familia los rangos van en
orden creciente y sin solaparse.

| Columnas | Contenido | Compatible con |
|---|---|---|
| 3 | inicio, fin, país | DB-IP IP to Country Lite (CSV); IPtoASN `ip2country-*.tsv` |
| 4 | inicio, fin, ASN, organización | DB-IP IP to ASN Lite (CSV) |
| 5 | inicio, fin, ASN, país, organización | IPtoASN `ip2asn-*.tsv` (no las variantes `-u32`) |

País: dos letras mayúsculas; vacío, `None` y `ZZ` significan desconocido. ASN `0` significa sin enrutar y
descarta la organización. Las filas sin ASN ni país no se guardan. Con DB-IP solo se carga un archivo a la
vez: no se combinan el de país y el de ASN.

## Archivo hostil

| Tope | Valor |
|---|---|
| `MAX_FILE_BYTES` | 200 MB (medido antes de abrir y contado al leer) |
| `MAX_ROWS` | 2.000.000 |
| `MAX_LINE_BYTES` | 1.000 (nunca se lee una línea mayor en memoria) |
| `MAX_RECORDS` | 300.000 combinaciones distintas de (ASN, país, organización) |
| `MAX_ORG_CHARS` | 120 |

Una sola fila inválida rechaza el archivo entero (una base a medias daría respuestas engañosas). Los errores
dan el número de línea y **nunca repiten el contenido**. A la organización se le quitan los caracteres de
control y de formato (incluidos los de dirección de texto), pero **no se escapa HTML**: eso le toca a quien la
muestre. No se aceptan comillas con saltos de línea ni archivos `.gz`.

Las rutas UNC (`\\servidor\...`, `//servidor/...`, `\\?\...`) se rechazan antes de tocar el disco: en Windows,
comprobar si existen ya conecta con el servidor. No se detectan unidades de red mapeadas ni enlaces que
apunten a una. Las carpetas permitidas y la extensión las debe exigir quien llama (`require_allowed_file`).

## Qué IP reciben datos

Solo las unicast públicas. La consulta a la tabla ni se hace para las demás, aunque la base traiga un rango
que las cubra. La IPv4 mapeada (`::ffff:a.b.c.d`) se evalúa como IPv4. Además de `ipaddress.is_global`, que
cambia entre versiones de Python y en 3.12.10 deja pasar multicast, `fec0::/10`, `5f00::/16` y `64:ff9b::` con
una IPv4 privada dentro, se excluyen:

- IPv4: multicast, reservadas, `192.0.0.0/24`, `192.88.99.0/24`, `192.31.196.0/24`, `192.52.193.0/24` y
  `192.175.48.0/24`.
- IPv6: todo lo que esté fuera de `2000::/3` (incluye NAT64), `2001::/23` (incluye Teredo), `2001:db8::/32`,
  `3fff::/20`, `2002::/16` (6to4) y `2620:4f:8000::/48`.

## Costo medido

Archivo sintético de 700.000 filas (550.000 IPv4 y 150.000 IPv6, 48 MB, 90.000 organizaciones), Python
3.12.10, con otras mediciones corriendo en la máquina: carga 6,8 a 7,6 s; 44 MB retenidos (pico 52 MB, según
`tracemalloc`); 9,3 µs por consulta. En la API la carga corre en el grupo de hilos de FastAPI (no frena el bucle de
eventos, aunque compite por la CPU) y admite una a la vez.

## Licencias

Páginas oficiales consultadas el 2026-11-28; **no se descargó ninguna base**. Las condiciones pueden cambiar:
revisarlas antes de distribuir datos. No es asesoramiento legal.

| Base | Licencia que declara la página | ¿Cuenta o clave? | Situación |
|---|---|---|---|
| [IPtoASN](https://iptoasn.com/) | PDDL 1.0 (dominio público) | No | **Recomendada**: sin condiciones de atribución |
| [DB-IP Lite país](https://db-ip.com/db/download/ip-to-country-lite) y [ASN](https://db-ip.com/db/download/ip-to-asn-lite) | CC BY 4.0 | No (casilla de aceptación) | Compatible. Si la app o un informe muestran sus datos hay que enlazar «IP Geolocation by DB-IP» a `https://db-ip.com` |
| [MaxMind GeoLite](https://www.maxmind.com/en/geolite/eula) | EULA propia, con CC BY-SA 4.0 y condiciones adicionales | Sí, cuenta y clave | Excluida: ni se incluye ni se descarga; su formato no está soportado |
| [IP2Location LITE](https://lite.ip2location.com/) | Gratis con atribución | Sí, cuenta | Excluida |
| [IPinfo Lite](https://ipinfo.io/developers/ipinfo-lite-database) | Con atribución | Sí, token | Excluida |

El «país» es lo que diga la base y no prueba dónde está el equipo (VPN, anycast, CDN). Falta comprobar qué
criterio usa IPtoASN para asignarlo.

## Sin comprobar

Ningún archivo real de IPtoASN ni de DB-IP se probó: los formatos salen de lo que publican sus páginas (en
DB-IP ASN, solo la lista de campos). Un archivo real con bytes que no sean UTF-8, filas solapadas u otro orden
sería rechazado.
