import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { useBeacon } from '@/lib/api/queries'
import { type Alert, type Beacon } from '@/lib/api/schemas'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { QueryBoundary } from '@/components/query-boundary'
import { StatCard } from '@/components/stat-card'
import { BeaconTable, GapsChart, TimesChart } from './beacon-charts'
import { isBeacon, num, seconds } from './beacon-format'
import { CopyFilterButton } from './copy-filter-button'

const MUTED = 'text-sm text-muted-foreground'

function Block({
  id,
  title,
  stats,
  children,
}: {
  id: string
  title: string
  stats?: [string, string][]
  children: React.ReactNode
}) {
  return (
    <section aria-labelledby={id} className='space-y-2 rounded-lg border p-3'>
      <h4 id={id} className='text-sm font-semibold'>
        {title}
      </h4>
      {stats && (
        <dl className='grid grid-cols-2 gap-x-3 gap-y-1 text-sm'>
          {stats.map(([term, value]) => (
            <div key={term}>
              <dt className='text-xs text-muted-foreground'>{term}</dt>
              <dd className='font-mono'>{value}</dd>
            </div>
          ))}
        </dl>
      )}
      {children}
    </section>
  )
}

type Numbers = {
  events: number
  median: number | null
  mad: number | null
  ratio: number | null
}

const stats = (n: Numbers): [string, string][] => [
  ['Datos usados', num(n.events)],
  ['Mediana', seconds(n.median)],
  ['MAD', seconds(n.mad)],
  ['Ratio (jitter)', num(n.ratio)],
]

// Sin veredicto (null) no se afirma ni que hay ritmo ni que falta.
function verdict(regular: boolean | null) {
  if (regular === null) {
    return 'Hay pocos datos para evaluar toda la captura: no se puede decir si hay un ritmo o no.'
  }
  return regular
    ? 'Mirando toda la captura, el ritmo se sostiene: cumple los límites de la regla.'
    : 'Mirando toda la captura, el ritmo no se sostiene: no cumple los límites de la regla. La alerta puede venir de un tramo regular dentro de un tráfico que en conjunto no lo es.'
}

function Terms({ thresholds }: { thresholds: Beacon['thresholds'] }) {
  return (
    <div className={`space-y-1 ${MUTED}`}>
      <p>
        Un beacon es un programa que «llama» al mismo destino cada cierto
        tiempo.
      </p>
      <p>
        <strong>Mediana:</strong> la espera del medio. La mitad de las esperas
        es más corta y la otra mitad más larga, así que unas pocas raras casi no
        la mueven.
      </p>
      <p>
        <strong>MAD</strong> (desviación absoluta mediana): cuánto se aparta
        normalmente cada espera de la mediana.
      </p>
      <p>
        <strong>Ratio o jitter:</strong> MAD dividido por la mediana; 0 es un
        ritmo exacto.
      </p>
      <p>
        {`La regla lo toma como regular si el ratio es como mucho ${num(thresholds.max_jitter)} (max_jitter), la mediana es de al menos ${seconds(thresholds.min_interval_seconds)} y hay al menos ${num(thresholds.min_events)} datos.`}
      </p>
    </div>
  )
}

function Analysis({ data }: { data: Beacon }) {
  // En TCP el evento es el intento (SYN); en UDP, cada datagrama.
  const udp = data.protocol === 'UDP'
  const unit = udp ? 'datagramas' : 'intentos de conexión'
  return (
    <div className='space-y-4'>
      <div className='grid grid-cols-[repeat(auto-fit,minmax(13rem,1fr))] gap-3'>
        <StatCard
          label='Intervalo habitual (mediana)'
          value={seconds(data.median)}
        />
        <StatCard
          label='Variación típica (MAD y ratio)'
          value={`${seconds(data.mad)} · ${num(data.ratio)}`}
        />
        <StatCard
          label={`Datos analizados (${unit})`}
          value={num(data.events)}
        />
      </div>
      <Terms thresholds={data.thresholds} />
      {data.truncated && (
        <p
          role='note'
          className='rounded-md border border-dashed p-2 text-sm font-medium'
        >
          {`Los datos están recortados: se analizaron ${num(data.events)} ${unit} y puede haber más. Eso vale también para «En toda la captura»: los números, el veredicto y los gráficos salen solo de lo analizado.`}
        </p>
      )}
      <Block
        id='beacon-alerta'
        title='Cuando alertó'
        stats={data.at_alert ? stats(data.at_alert) : undefined}
      >
        <p className={MUTED}>
          {data.at_alert
            ? 'Los números que había cuando la regla avisó.'
            : 'No hay datos del momento en que alertó.'}
        </p>
      </Block>
      <Block
        id='beacon-total'
        title='En toda la captura'
        stats={[...stats(data), ['Promedio', seconds(data.mean)]]}
      >
        <p className='text-sm font-medium'>{verdict(data.regular)}</p>
      </Block>
      <div className='space-y-1.5'>
        <h4 className='text-sm font-semibold'>¿Cuándo se conectó?</h4>
        <p className={MUTED}>
          {`Cada raya es el momento de ${udp ? 'un datagrama' : 'un intento de conexión'}, de izquierda a derecha. Rayas separadas parejo sugieren un ritmo; si son muchas se juntan, y eso no significa tráfico continuo. No muestra qué se envió ni qué programa lo hizo.`}
        </p>
        <TimesChart times={data.times} />
      </div>
      <div className='space-y-1.5'>
        <h4 className='text-sm font-semibold'>
          ¿Cuánto esperó entre una y otra?
        </h4>
        <p className={MUTED}>
          Cuanto más se parecen las esperas entre sí, más regular es el ritmo.
          Que se parezcan no dice por qué ocurre ni si es dañino.
        </p>
        <GapsChart data={data} />
      </div>
      <BeaconTable data={data} />
      <div className='space-y-1 rounded-lg border bg-muted/30 p-3 text-sm'>
        <h4 className='font-semibold'>Qué no prueba</h4>
        <p>
          Un ritmo regular no prueba que haya malware: actualizadores, monitoreo
          y la sincronización de hora (NTP) también llaman cada tanto. Revisá el
          destino y el programa.
        </p>
        <p>
          Y al revés: un jitter alto puede esconder un beacon, porque hay
          malware que cambia su espera al azar.
        </p>
      </div>
      <div className='space-y-2'>
        <Link
          to='/capturas/sesiones'
          search={{
            ip: data.src,
            port: data.port,
            protocol: data.protocol,
            page: 1,
            size: 50,
          }}
          className='inline-block rounded text-sm font-medium underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'
        >
          Ver conexiones
        </Link>
        <p className='text-xs wrap-anywhere text-muted-foreground'>
          {`Abre las sesiones de ${data.src} en ${data.protocol} y el puerto ${data.port}; puede incluir otros destinos.`}
        </p>
        <CopyFilterButton
          filter={data.wireshark_filter}
          label='Copiar filtro de estas conexiones'
        />
      </div>
    </div>
  )
}

/** Aparte para que el pedido salga recién al abrir la sección. */
function BeaconQuery({ alertId }: { alertId: number }) {
  const query = useBeacon(alertId)
  return (
    <QueryBoundary
      query={query}
      skeleton={
        <Skeleton
          className='h-40 w-full'
          role='status'
          aria-label='Cargando el análisis del ritmo'
        />
      }
    >
      {(data) => <Analysis data={data} />}
    </QueryBoundary>
  )
}

/** «¿Por qué parece un beacon?»: solo en alertas de beaconing y a pedido. */
export function BeaconSection({
  alert,
  defaultOpen = false,
}: {
  alert: Alert
  defaultOpen?: boolean
}) {
  const [open, setOpen] = useState(defaultOpen)
  if (!isBeacon(alert)) return null
  return (
    <section aria-labelledby='beacon-title' className='space-y-2'>
      <h3 id='beacon-title' className='text-sm font-semibold'>
        ¿Por qué parece un beacon?
      </h3>
      <Button
        type='button'
        variant='outline'
        size='sm'
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {open ? 'Ocultar el análisis' : 'Ver el análisis del ritmo'}
      </Button>
      {open && <BeaconQuery alertId={alert.id} />}
    </section>
  )
}
