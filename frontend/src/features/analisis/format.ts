export const num = (n: number) => n.toLocaleString('es-AR')

export const plural = (n: number, one: string, many: string) =>
  `${num(n)} ${n === 1 ? one : many}`

export const sessionCount = (n: number) => plural(n, 'sesión', 'sesiones')
