const PATHS = {
  equipo: 'M3 5h18v11H3zM9 20h6M12 16v4',
  servidor: 'M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.01M8 16.5h.01M12 7.5h4M12 16.5h4',
  web: 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
  dns: 'M5 4h14v16H5zM9 4v16M12 9h4M12 13h4',
  hora: 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M12 7v5l3 2',
  consola: 'M3 5h18v14H3zM7 10l3 2.5L7 15M13 15h4',
  remoto: 'M3 4h18v12H3zM9 20h6M12 16v4M10 8l6 3-3 1-1 3z',
  archivos:
    'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM12 16v-5M9.5 13.5L12 11l2.5 2.5',
  correo: 'M3 6h18v12H3zM3 7l9 7 9-7',
  red: 'M12 8v8M5 16v-4h14v4M10 3h4v5h-4zM3 16h4v5H3zM10 16h4v5h-4zM17 16h4v5h-4z',
  desconocido:
    'M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17h.01',
} as const

export type IconKind = keyof typeof PATHS

export const iconPath = (kind: IconKind) => PATHS[kind]

// Los nombres son los que pone el backend según el número de puerto.
const BY_SERVICE: Readonly<Record<string, IconKind>> = {
  HTTP: 'web',
  HTTPS: 'web',
  'HTTP alterno': 'web',
  DNS: 'dns',
  mDNS: 'dns',
  NTP: 'hora',
  SSH: 'consola',
  Telnet: 'consola',
  RDP: 'remoto',
  FTP: 'archivos',
  'FTP datos': 'archivos',
  SMB: 'archivos',
  WinRM: 'consola',
  LDAP: 'servidor',
  SMTP: 'correo',
  POP3: 'correo',
  POP3S: 'correo',
  IMAP: 'correo',
  IMAPS: 'correo',
}

/** `served`: servicios por los que se le conectaron; vacío = no se sabe qué es. */
export function iconFor(served: readonly string[]): IconKind {
  const kinds = new Set(served.map((s) => BY_SERVICE[s] ?? 'desconocido'))
  if (kinds.size === 0) return 'equipo'
  return kinds.size === 1 ? [...kinds][0] : 'servidor'
}
