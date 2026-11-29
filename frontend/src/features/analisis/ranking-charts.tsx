import { Link } from '@tanstack/react-router'
import { type Analytics } from '@/lib/api/schemas'
import { formatBytes } from '@/lib/format'
import { geoText, GeoNotes } from '@/components/geo'
import { BarList } from './bar-list'
import { ChartCard } from './chart-card'
import { num, plural, sessionCount } from './format'
import { SessionsLink } from './sessions-link'
import { LINK } from './styles'

export function DestinationsChart({ data }: { data: Analytics }) {
  const rows = data.destinations
  const hasGeo = rows.some((d) => d.geo)
  return (
    <ChartCard
      title='Enviado y recibido por destino externo'
      help='analisis_destinos'
      look='¿Con quién de afuera se intercambió más? Buscá destinos que no reconozcas, o donde lo enviado supere por mucho a lo recibido. Barra lisa: enviado. Barra rayada: recibido. Se muestran hasta 15 destinos. Tocá una IP para ver sus sesiones.'
      notProve='Subir mucho no demuestra que se hayan robado datos: copias de seguridad, videollamadas o subir un archivo también lo hacen. Los bytes no dicen qué contenido viajó.'
      empty={
        rows.length === 0
          ? 'No hay tráfico con destinos externos en esta captura.'
          : null
      }
      table={{
        head: [
          'Destino',
          'Enviado',
          'Recibido',
          'Sesiones',
          ...(hasGeo ? ['País y red (ASN)'] : []),
        ],
        rows: rows.map((d) => [
          d.ip,
          formatBytes(d.sent),
          formatBytes(d.received),
          num(d.sessions),
          ...(hasGeo ? [d.geo ? geoText(d.geo) : 'sin dato'] : []),
        ]),
      }}
    >
      <BarList
        items={rows.map((d) => ({
          key: d.ip,
          label: <SessionsLink name={d.ip} ip={d.ip} />,
          detail: [sessionCount(d.sessions), d.geo && geoText(d.geo)]
            .filter(Boolean)
            .join(' · '),
          bars: [
            { text: `Enviado: ${formatBytes(d.sent)}`, value: d.sent },
            {
              text: `Recibido: ${formatBytes(d.received)}`,
              value: d.received,
              striped: true,
            },
          ],
        }))}
      />
      {hasGeo && <GeoNotes />}
    </ChartCard>
  )
}

const serviceName = (service: string | null) => service ?? 'Sin nombre conocido'

export function PortsChart({ data }: { data: Analytics }) {
  const rows = data.ports.map((p) => ({
    ...p,
    name: `${p.protocol} ${p.port}`,
  }))
  return (
    <ChartCard
      title='Puertos y servicios'
      help='analisis_puertos'
      look='¿A qué servicios se conectaron? La barra cuenta sesiones. Preguntate si cada puerto tiene sentido en esta red. Se muestran hasta 15. El enlace abre Sesiones con ese protocolo y número de puerto, y puede incluir sesiones que lo usan como puerto de origen.'
      notProve='El nombre del servicio sale del número de puerto: cualquier programa puede usar cualquier puerto. Un puerto raro no es malicioso por sí solo, y uno común no garantiza que sea inofensivo.'
      empty={
        rows.length === 0 ? 'No hay sesiones TCP ni UDP con puertos.' : null
      }
      table={{
        head: ['Puerto', 'Servicio habitual', 'Sesiones', 'Bytes'],
        rows: rows.map((p) => [
          p.name,
          serviceName(p.service),
          num(p.sessions),
          formatBytes(p.bytes),
        ]),
      }}
    >
      <BarList
        items={rows.map((p) => ({
          key: p.name,
          label: (
            <>
              <SessionsLink name={p.name} protocol={p.protocol} port={p.port} />{' '}
              <span className='font-normal text-muted-foreground'>
                {serviceName(p.service)}
              </span>
            </>
          ),
          detail: formatBytes(p.bytes),
          bars: [{ text: sessionCount(p.sessions), value: p.sessions }],
        }))}
      />
    </ChartCard>
  )
}

type BucketsProps = {
  title: string
  look: string
  notProve: string
  buckets: Analytics['durations']
}

/** Reparto de sesiones en rangos (duración o tamaño). */
export function BucketsChart({ buckets, ...text }: BucketsProps) {
  return (
    <ChartCard
      {...text}
      help='analisis_sesiones'
      empty={
        buckets.every((b) => b.count === 0)
          ? 'No hay sesiones para repartir en rangos.'
          : null
      }
      table={{
        head: ['Rango', 'Sesiones'],
        rows: buckets.map((b) => [b.label, num(b.count)]),
      }}
    >
      <BarList
        items={buckets.map((b) => ({
          key: b.label,
          label: b.label,
          bars: [{ text: sessionCount(b.count), value: b.count }],
        }))}
      />
    </ChartCard>
  )
}

export function DnsChart({ data }: { data: Analytics }) {
  const rows = data.dns_domains
  return (
    <ChartCard
      title='Dominios DNS más consultados'
      help='dns'
      look='¿Qué nombres se preguntaron más? Fijate si hay nombres que no reconozcas, muy largos o que parezcan generados al azar. Se muestran hasta 15.'
      notProve='Consultar un nombre no demuestra que alguien haya visitado el sitio, y consultarlo mucho no lo vuelve malicioso: muchas aplicaciones preguntan solas. El DNS cifrado no aparece acá.'
      empty={
        rows.length === 0
          ? 'No hay consultas DNS visibles en la captura.'
          : null
      }
      table={{
        head: ['Dominio', 'Consultas'],
        rows: rows.map((d) => [d.name, num(d.queries)]),
      }}
    >
      <BarList
        items={rows.map((d) => ({
          key: d.name,
          label: d.name,
          bars: [
            {
              text: plural(d.queries, 'consulta', 'consultas'),
              value: d.queries,
            },
          ],
        }))}
      />
      <p className='text-sm'>
        <Link to='/capturas/trafico' className={LINK}>
          Ver el detalle en DNS y HTTP
        </Link>
      </p>
    </ChartCard>
  )
}
