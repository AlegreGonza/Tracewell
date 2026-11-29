// Textos de `issues` y `unsupported` (ver backend/domain/artifacts/README.md).
const ISSUES: Record<string, string> = {
  huecos: 'Faltan bytes en la captura',
  tamano_inconsistente: 'Los tamaños no coinciden',
  solape_distinto: 'La misma parte del archivo llegó con contenidos distintos',
  tope_de_bytes: 'Se llegó al tope de tamaño del análisis',
  expulsado_por_tope: 'Se descartó para no pasar un tope del análisis',
  sin_syn: 'No se vio el inicio de la conexión de datos',
  sin_fin: 'No se vio el cierre de la conexión de datos',
  sin_canal_de_datos: 'No se vio la conexión de datos',
  conexiones_multiples: 'Hubo más de una conexión de datos posible',
  datos_en_ambos_sentidos:
    'La conexión de datos llevó datos en los dos sentidos',
  sin_confirmacion: 'No se vio la confirmación de FTP',
  error_ftp: 'FTP respondió con un error',
  modo_no_binario:
    'No se vio el modo binario: en modo texto los bytes pueden cambiar',
  reanudada: 'Fue la reanudación de una transferencia anterior',
  anexado: 'Se agregó al final de un archivo que ya existía',
  hueco_en_control: 'Faltan mensajes de la conexión de control FTP',
  sin_apertura: 'No se vio la apertura del archivo (SMB)',
  sin_cierre: 'No se vio el cierre del archivo (SMB)',
  escritura_sin_confirmar: 'Hubo escrituras sin respuesta',
  escritura_fallida: 'Una escritura falló',
  lectura_y_escritura: 'El archivo se leyó y se escribió con la misma apertura',
  hueco_en_la_captura: 'Faltan bytes de la conexión SMB',
  mensaje_malformado: 'Llegó un mensaje SMB mal formado',
  multicanal: 'SMB usó varias conexiones a la vez',
  otro_handle: 'El archivo también se tocó desde otra apertura',
  rdma: 'Parte de los datos viajó por RDMA, que no se interpreta',
  smb_cifrado: 'Llegó tráfico SMB cifrado con el archivo abierto',
  smb_comprimido: 'Llegó tráfico SMB comprimido con el archivo abierto',
  smb1: 'Llegó tráfico SMB1 con el archivo abierto',
}

const UNSUPPORTED: Record<string, string> = {
  smb_cifrado: 'SMB cifrado (conexiones)',
  smb_comprimido: 'SMB comprimido (conexiones)',
  smb1: 'SMB1, la versión antigua (conexiones)',
  ftps: 'FTPS, o sea FTP cifrado',
  ftp_sin_negociacion: 'FTP sin ver cómo se acordó la conexión de datos',
}

// Un código desconocido se muestra tal cual (hasOwn: "constructor" no es un texto).
const translate = (texts: Record<string, string>) => (code: string) =>
  Object.hasOwn(texts, code) ? texts[code] : code

export const issueText = translate(ISSUES)
export const unsupportedText = translate(UNSUPPORTED)
