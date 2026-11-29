import { Link } from '@tanstack/react-router'
import { LINK } from '@/features/analisis/styles'

/** Abre una sesión en el panel lateral de Sesiones. */
export function SessionLink({
  id,
  label,
  children,
}: {
  id: number
  label: string
  children: React.ReactNode
}) {
  return (
    <Link
      to='/capturas/sesiones'
      search={{ sesion: id, page: 1, size: 50 }}
      aria-label={label}
      className={LINK}
    >
      {children}
    </Link>
  )
}
