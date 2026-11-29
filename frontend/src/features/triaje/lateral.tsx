import { useMemo, useState } from 'react'
import { type ColumnDef } from '@tanstack/react-table'
import { useLateral } from '@/lib/api/queries'
import { type Lateral } from '@/lib/api/schemas'
import { formatTime } from '@/lib/format'
import { EmptyState } from '@/components/empty-state'
import { HelpTip } from '@/components/help-tip'
import { Notice } from '@/components/notice'
import { QueryBoundary } from '@/components/query-boundary'
import { ReadingNotes } from '@/components/reading-notes'
import { DataGrid } from '@/features/equipos/components/data-grid'
import { NativeSelect } from '@/features/equipos/components/native-select'
import { LateralGraph } from './lateral-graph'
import { SessionLink } from './session-link'

type Edge = Lateral['edges'][number]

const address = { meta: { className: 'font-mono text-xs' } }

const COLUMNS: ColumnDef<Edge, unknown>[] = [
  { accessorKey: 'src', header: 'Origen', ...address },
  { accessorKey: 'dst', header: 'Destino', ...address },
  {
    accessorKey: 'service',
    header: 'Servicio',
    cell: ({ row }) => `${row.original.service} (puerto ${row.original.port})`,
  },
  { accessorKey: 'sessions', header: 'Conexiones' },
  {
    accessorKey: 'first_ts',
    header: 'Primera conexión observada',
    cell: ({ row: { original: e } }) => (
      <SessionLink
        id={e.first_session_id}
        label={`Primera conexión observada de ${e.src} a ${e.dst} por ${e.service}: sesión ${e.first_session_id}`}
      >
        {formatTime(e.first_ts)} · sesión #{e.first_session_id}
      </SessionLink>
    ),
  },
]

const searchText = (e: Edge) => `${e.src} ${e.dst} ${e.service} ${e.port}`

function Connections({ data }: { data: Lateral }) {
  const [service, setService] = useState('')
  const edges = useMemo(
    () => data.edges.filter((e) => !service || e.service === service),
    [data.edges, service]
  )
  const options = [...new Set(data.edges.map((e) => e.service))].sort()

  return (
    <div className='space-y-3'>
      <NativeSelect
        label='Servicio'
        value={service}
        onChange={(e) => setService(e.target.value)}
      >
        <option value=''>Todos</option>
        {options.map((o) => (
          <option key={o} value={o}>
            {o}
          </option>
        ))}
      </NativeSelect>
      <LateralGraph edges={edges} />
      <DataGrid
        data={edges}
        columns={COLUMNS}
        label='Conexiones internas observadas'
        searchText={searchText}
        searchPlaceholder='Filtrar por IP, servicio o puerto'
      />
    </div>
  )
}

export function LateralView() {
  const query = useLateral()
  return (
    <section aria-labelledby='triaje-lateral' className='space-y-3'>
      <div className='flex items-center gap-1'>
        <h2 id='triaje-lateral' className='text-lg font-semibold'>
          Movimientos internos
        </h2>
        <HelpTip topic='triaje_lateral' />
      </div>
      <ReadingNotes
        look='¿Qué equipos internos les abrieron conexiones de administración (SMB, RDP, WinRM, SSH o LDAP) a otros? Buscá equipos que se conectan a muchos, o cadenas que no esperabas.'
        notProve='La primera conexión observada es la primera que aparece en esta captura: no prueba cuál fue el primer salto, ni que haya un ataque (administrar equipos así es normal). Si la captura empezó a mitad de una conexión, el sentido de la flecha puede ser inexacto. Una conexión cuenta aunque haya sido rechazada o no tenga respuesta: no prueba que alguien haya entrado. El servicio se deduce del número de puerto.'
      />
      <QueryBoundary query={query}>
        {(data) => (
          <>
            {data.truncated && (
              <Notice>
                Datos recortados: se llegó a un tope, así que pueden faltar
                conexiones en el grafo y en la tabla.
              </Notice>
            )}
            {data.edges.length === 0 ? (
              <EmptyState>
                No se observaron conexiones de administración entre equipos
                internos. Eso no demuestra que no las haya habido: la captura
                puede no verlas o usar otros puertos.
              </EmptyState>
            ) : (
              <Connections data={data} />
            )}
          </>
        )}
      </QueryBoundary>
    </section>
  )
}
