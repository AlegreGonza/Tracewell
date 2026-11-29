# `backend/domain/artifacts`

Extrae los archivos transferidos por FTP y SMB2/3 en claro. Lógica pura: una pasada en streaming sobre
paquetes Ethernet; no escribe a disco ni ejecuta nada. La API lo usa en `GET /api/artifacts` (ver
`backend/api/README.md`).

```python
collector = ArtifactCollector()
for index, _, pkt in iter_indexed(path):
    collector.add(pkt, index)
result = collector.result()   # artifacts, capped, unsupported
```

`scan.scan_artifacts(path, cancelled)` hace esa pasada sobre un archivo y lanza `ScanCancelled` si `cancelled()`
(consultado cada `PROGRESS_EVERY` paquetes) es verdadero. `extract_artifacts(packets)` es el atajo en memoria. Tras `result()` no se admiten más paquetes.

| Módulo | Qué hace |
|---|---|
| `scan.py` | Segunda pasada sobre el pcap, cancelable |
| `extract.py` | Reparte: puerto 21, puerto 445 y canales de datos FTP esperados |
| `ftp.py` | Canal de control (`PORT`, `EPRT`, 227, 229) y su canal de datos |
| `smb.py` | NetBIOS + SMB2: `CREATE`, `READ`, `WRITE`, `CLOSE`, EOF de `SET_INFO`, `TREE_CONNECT` |
| `tcp.py` | Segmentos y reensamblado con huecos explícitos |
| `model.py` | Topes, buffer disperso por offset, `Artifact` |

## Hash fiel

`sha256` y `content` existen solo si `complete`, es decir, si `issues` está vacío. En otro caso `size` son los
bytes obtenidos (no el tamaño del archivo) y no se entrega contenido, ni siquiera parcial. `kind` y `risky`
salen de los primeros bytes y quedan vacíos o genéricos si falta el inicio.

FTP exige: modo binario visto (`TYPE I` o `L 8`), SYN y FIN de quien envía, sin huecos hasta el FIN,
respuesta 226/250 y, en descargas, que coincida con `SIZE` o con «(N bytes)» de 150.

SMB exige: sin huecos desde 0. En descargas, el tamaño que informó `CREATE` (no hace falta ver `CLOSE`).
En subidas, `CLOSE` correcto, todas las escrituras respondidas y que coincidan el EOF de `SET_INFO` y de
`CLOSE` cuando viajan. Un archivo que ya existía solo cuenta si las escrituras lo cubren entero.

| `issues` | Significado |
|---|---|
| `huecos`, `tamano_inconsistente`, `solape_distinto` | Faltan bytes, no cierran los tamaños o el mismo offset cambió |
| `tope_de_bytes`, `expulsado_por_tope` | Se llegó a un `MAX_*` |
| `sin_syn`, `sin_fin`, `sin_canal_de_datos`, `conexiones_multiples`, `datos_en_ambos_sentidos` | Canal de datos FTP |
| `sin_confirmacion`, `error_ftp`, `modo_no_binario`, `reanudada`, `anexado`, `hueco_en_control` | Control FTP |
| `sin_apertura`, `sin_cierre`, `escritura_sin_confirmar`, `escritura_fallida`, `lectura_y_escritura` | Handle SMB |
| `hueco_en_la_captura`, `mensaje_malformado`, `multicanal`, `otro_handle`, `rdma` | Conexión SMB |
| `solape_distinto`, `retransmision_sin_verificar` | TCP de SMB: repetido distinto o ya no comparable |
| `smb_cifrado`, `smb_comprimido`, `smb1` | Llegó algo que no se interpreta con el archivo abierto |

`unsupported` cuenta `smb_cifrado`, `smb_comprimido`, `smb1` (una vez por conexión), `ftps` y
`ftp_sin_negociacion`. Una lista vacía no prueba que no hubo transferencias.

## Captura hostil

Los topes están en `model.py`. Los huecos y offsets enormes no reservan memoria. El contenido retenido no pasa
de `MAX_TOTAL_BYTES` y lo que está a medio armar, de `MAX_TRANSIT_BYTES` (mientras se arma la salida hay una
copia momentánea de un archivo). Al llegar a un tope, `capped` es verdadero.

`name` es solo texto (controles y marcas de dirección reemplazados) y puede traer `\`, `/` o `..`:
nunca usarlo como ruta. Para sugerir una descarga, usar `safe_name`.

En `PORT`/`EPRT` la IP anunciada debe ser la del cliente; en 227 se ignora (NAT) y vale la del servidor de
control. Así un comando no puede asociar tráfico de terceros.

## Límites

- Solo FTP en el puerto 21 y SMB en el 445 (no 139 ni QUIC). Sin FXP ni modo activo tras un NAT sin ALG.
  Los modos `MODE B/C/Z` no se detectan: se hashearían los bytes del cable.
- FTP sin `TYPE I` visto no da hash: en ASCII los bytes en el cable no son los del archivo.
- El control FTP no espera segmentos desordenados: se toman como hueco (marca de más, nunca de menos).
- No se verifican checksums TCP/IP ni firmas SMB; los fragmentos IP no se reensamblan.
- En SMB lo retransmitido se compara con los últimos `MAX_HISTORY_BYTES` (512 KiB) de cada sentido. Si difiere,
  o es anterior a ese historial, quedan sin hash los archivos abiertos, los posteriores de esa conexión y los
  terminados después de esos bytes. No se compara lo anterior a un hueco ni el keepalive de un byte nulo.
- No se siguen `IOCTL` de copia en el servidor, renombrados ni borrados.
- El hash es de lo que se vio en la red; no prueba cómo quedó el archivo en disco.
- Los formatos siguen RFC 959, RFC 2428 y [MS-SMB2] 2.2. Solo se probaron con capturas sintéticas armadas
  con las mismas suposiciones: **falta validar con capturas reales** (Windows y Samba).

## Tests

`python -m pytest backend/domain/artifacts -q -p no:cacheprovider`. Las capturas se arman en `tests/helpers.py`.
