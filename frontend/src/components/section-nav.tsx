import { Link, useRouterState } from '@tanstack/react-router'
import { VIEWS } from '@/features/red/search'

type Item = { label: string; to: string; vista?: string }

const GROUPS: { title: string; items: Item[] }[] = [
  {
    title: 'Investigar',
    items: [
      { label: 'Qué reviso primero', to: '/capturas/triaje' },
      { label: 'MITRE ATT&CK', to: '/capturas/alertas' },
      { label: 'Cronología', to: '/capturas/cronologia' },
      { label: 'Beaconing', to: '/capturas/alertas', vista: 'beaconing' },
      { label: 'Movimiento lateral', to: '/capturas/triaje', vista: 'lateral' },
      {
        label: 'Historia de una alerta',
        to: '/capturas/alertas',
        vista: 'historia',
      },
      { label: 'Indicadores', to: '/capturas/indicadores' },
    ],
  },
  {
    title: 'Ver la red',
    items: VIEWS.map((v) => ({
      label: v.label,
      to: '/capturas/red',
      vista: v.id,
    })),
  },
]

/** Pestañas agrupadas «Investigar» y «Ver la red», como enlaces. */
export function SectionNav() {
  const { pathname, vista } = useRouterState({
    select: (s) => ({
      pathname: s.location.pathname.replace(/\/$/, ''),
      vista: (s.location.search as { vista?: string }).vista,
    }),
  })
  // Sin `vista`, la red abre en el mapa.
  const current = vista ?? (pathname === '/capturas/red' ? 'mapa' : undefined)
  return (
    <div className='mb-4 space-y-2'>
      {GROUPS.map((group) => (
        <div
          key={group.title}
          className='flex flex-col gap-1 md:flex-row md:items-center md:gap-3'
        >
          <span
            aria-hidden='true'
            className='w-24 shrink-0 text-[0.7rem] tracking-widest text-muted-foreground uppercase'
          >
            {group.title}
          </span>
          <nav aria-label={group.title} className='tw-pills'>
            {group.items.map((item) => (
              <Link
                key={item.label}
                to={item.to}
                // `to` es dinámico: el router no puede tipar la búsqueda.
                search={(item.vista ? { vista: item.vista } : {}) as never}
                // El activo sale de `vista`, no de comparar toda la búsqueda.
                activeOptions={{ exact: true, includeSearch: true }}
                activeProps={{}}
                aria-current={
                  pathname === item.to && current === item.vista
                    ? 'page'
                    : undefined
                }
                className='tw-pill'
              >
                {item.label}
              </Link>
            ))}
          </nav>
        </div>
      ))}
    </div>
  )
}
