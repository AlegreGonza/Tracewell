import { useAnalytics } from '@/lib/api/queries'
import { type Analytics } from '@/lib/api/schemas'
import { RequireCapture } from '@/components/empty-capture'
import { Notice } from '@/components/notice'
import { Page } from '@/components/page'
import { QueryBoundary } from '@/components/query-boundary'
import {
  BucketsChart,
  DestinationsChart,
  DnsChart,
  PortsChart,
} from './ranking-charts'
import { AlertsChart, HeatmapChart } from './time-charts'

/** Con menos sesiones que esto, una distribución dice muy poco. */
const FEW_SESSIONS = 10

function Charts({ data }: { data: Analytics }) {
  return (
    <div className='space-y-4'>
      {data.truncated && (
        <Notice>
          Datos recortados: el análisis llegó a un tope, así que estos gráficos
          no incluyen todo el tráfico de la captura.
        </Notice>
      )}
      {data.sessions_total < FEW_SESSIONS && (
        <Notice>
          Muy pocos datos: con tan pocas sesiones, estos gráficos no alcanzan
          para decir qué es habitual y qué no.
        </Notice>
      )}
      <div className='grid grid-cols-1 items-start gap-4 lg:grid-cols-2'>
        <DestinationsChart data={data} />
        <PortsChart data={data} />
        <div className='min-w-0 lg:col-span-2'>
          <HeatmapChart data={data} />
        </div>
        <BucketsChart
          title='Duración de las sesiones'
          look='¿Las conversaciones fueron cortas o largas? Mirá cuál es el rango habitual y qué queda fuera de él.'
          notProve='Una sesión larga no es sospechosa por sí sola (notificaciones, videollamadas), y una muy corta no significa que haya fallado. Solo cuenta lo que entró en la captura.'
          buckets={data.durations}
        />
        <BucketsChart
          title='Tamaño de las sesiones'
          look='¿Cuántos datos movió cada conversación? Muchas sesiones diminutas pueden ser intentos sin respuesta o consultas; las muy grandes, transferencias.'
          notProve='El tamaño no dice qué se transfirió ni en qué sentido, y una transferencia grande no es por sí sola un problema.'
          buckets={data.sizes}
        />
        <DnsChart data={data} />
        <AlertsChart data={data} />
      </div>
    </div>
  )
}

function AnalisisContent() {
  const query = useAnalytics()
  return (
    <QueryBoundary
      query={query}
      isEmpty={(d) => d.sessions_total === 0}
      empty={
        <p className='text-sm text-muted-foreground'>
          Esta captura no tiene sesiones para analizar.
        </p>
      }
    >
      {(data) => <Charts data={data} />}
    </QueryBoundary>
  )
}

export function Analisis() {
  return (
    <Page
      title='Análisis de datos'
      description='Gráficos para hacerse preguntas sobre la captura. Son pistas para investigar, no conclusiones.'
    >
      <RequireCapture>
        <AnalisisContent />
      </RequireCapture>
    </Page>
  )
}
