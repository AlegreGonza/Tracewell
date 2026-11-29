import { Link } from '@tanstack/react-router'
import { LINK } from './styles'

type Filters = {
  ip?: string
  protocol?: string
  port?: number
  from?: number
  to?: number
}

/** Enlace a Sesiones con los filtros que esa pantalla admite. */
export function SessionsLink({
  name,
  label = `Ver sesiones de ${name}`,
  ...filters
}: Filters & { name: string; label?: string }) {
  return (
    <Link
      to='/capturas/sesiones'
      search={{ ...filters, page: 1, size: 50 }}
      aria-label={label}
      className={LINK}
    >
      {name}
    </Link>
  )
}
