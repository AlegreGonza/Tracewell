import { type ComponentType } from 'react'
import { getRouteApi } from '@tanstack/react-router'
import { useNetwork } from '@/lib/api/queries'
import type { Network } from '@/lib/api/schemas'
import { formatBytes } from '@/lib/format'
import { RequireCapture } from '@/components/empty-capture'
import { Notice } from '@/components/notice'
import { Page } from '@/components/page'
import { QueryBoundary } from '@/components/query-boundary'
import { SectionNav } from '@/components/section-nav'
import { CardSkeleton } from '@/components/skeletons'
import { num, plural, sessionCount } from '@/features/analisis/format'
import { volume } from './data'
import { Flows } from './flows'
import { LiveMap } from './map'
import { PatternsView } from './patterns'
import { Rankings } from './rankings'
import { type VIEWS } from './search'
import { Trends } from './trends'
import { XRay } from './xray'

/** Con menos sesiones que esto, un dibujo de la red dice muy poco. */
const FEW_SESSIONS = 10

const CONTENT: Record<
  (typeof VIEWS)[number]['id'],
  ComponentType<{ data: Network }>
> = {
  mapa: LiveMap,
  flujos: Flows,
  tendencias: Trends,
  patrones: PatternsView,
  rankings: Rankings,
  radiografia: XRay,
}

const route = getRouteApi('/_app/capturas/red/')

function Views({ data }: { data: Network }) {
  const { vista = 'mapa' } = route.useSearch()
  const { others } = data
  const View = CONTENT[vista]
  return (
    <div className='space-y-4'>
      {data.truncated && (
        <Notice>
          Datos recortados: el análisis llegó a un tope, así que estas vistas no
          incluyen todo el tráfico de la captura.
        </Notice>
      )}
      {data.sessions_total < FEW_SESSIONS && (
        <Notice>
          Muy pocos datos: con tan pocas sesiones, no alcanza para decir qué es
          habitual y qué no.
        </Notice>
      )}
      {others.flows > 0 && (
        <Notice>
          No es el total: se detallan {num(data.flows.length)} flujos (primero
          los que tienen alerta, después los de más bytes) y quedan{' '}
          {plural(others.flows, 'flujo', 'flujos')} (
          {sessionCount(others.sessions)}, {formatBytes(volume(others))}) sin
          detalle. En ese resto también puede haber conversaciones con alerta:
          revisá la pantalla de Alertas.
        </Notice>
      )}
      <p className='text-sm text-muted-foreground'>
        Acá una alerta solo se marca si se puede unir con certeza a una
        conversación. Las demás siguen en la pantalla de Alertas.
      </p>
      <div className='min-w-0'>
        <View data={data} />
      </div>
    </div>
  )
}

function RedContent() {
  const query = useNetwork()
  return (
    <QueryBoundary
      query={query}
      skeleton={<CardSkeleton />}
      isEmpty={(d) => d.sessions_total === 0}
      empty={
        <p className='text-sm text-muted-foreground'>
          Esta captura no tiene sesiones para dibujar. Eso no significa que esté
          todo bien: solo que no hay conversaciones que analizar.
        </p>
      }
    >
      {(data) => <Views data={data} />}
    </QueryBoundary>
  )
}

export function Red() {
  return (
    <Page
      title='Ver la red'
      description='Quién habló con quién, cuánto y cuándo. Son pistas para investigar, no conclusiones.'
    >
      <SectionNav />
      <RequireCapture>
        <RedContent />
      </RequireCapture>
    </Page>
  )
}
