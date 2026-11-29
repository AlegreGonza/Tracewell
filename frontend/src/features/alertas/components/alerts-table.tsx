import { useMemo, useState } from 'react'
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  type SortingState,
  useReactTable,
} from '@tanstack/react-table'
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react'
import { type Alert } from '@/lib/api/schemas'
import { formatEndpoint, formatTime } from '@/lib/format'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { SeverityBadge } from '@/components/severity-badge'
import { severityRank } from '../attack'

const col = createColumnHelper<Alert>()

const columns = [
  col.accessor((r) => severityRank(r.severity), {
    id: 'severity',
    header: 'Severidad',
    cell: (c) => <SeverityBadge severity={c.row.original.severity} />,
    sortDescFirst: true,
  }),
  col.accessor((r) => r.name, {
    id: 'name',
    header: 'Alerta',
    cell: (c) => c.getValue(),
  }),
  col.accessor((r) => r.src_ip ?? '', {
    id: 'endpoints',
    header: 'Origen → destino',
    cell: (c) => (
      <span className='font-mono text-xs text-muted-foreground'>
        {formatEndpoint(c.row.original.src_ip)} →{' '}
        {formatEndpoint(c.row.original.dst_ip)}
      </span>
    ),
  }),
  col.accessor((r) => r.mitre_technique ?? '', {
    id: 'technique',
    header: 'Técnica',
    cell: (c) => (
      <span className='font-mono text-xs'>{c.getValue() || '—'}</span>
    ),
  }),
  col.accessor((r) => r.first_ts ?? 0, {
    id: 'time',
    header: 'Hora',
    cell: (c) => (
      <span className='font-mono text-xs whitespace-nowrap'>
        {formatTime(c.row.original.first_ts)}
      </span>
    ),
  }),
]

type AlertsTableProps = {
  rows: Alert[]
  selectedId?: number
  onOpen: (id: number) => void
}

/** Tabla de alertas ordenable; Enter o clic en el nombre abre el detalle. */
export function AlertsTable({ rows, selectedId, onOpen }: AlertsTableProps) {
  const [sorting, setSorting] = useState<SortingState>([
    { id: 'severity', desc: true },
  ])
  const data = useMemo(() => rows, [rows])
  const table = useReactTable({
    data,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getRowId: (r) => String(r.id),
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  })

  return (
    <div className='overflow-x-auto rounded-md border'>
      <Table>
        <TableHeader>
          {table.getHeaderGroups().map((hg) => (
            <TableRow key={hg.id}>
              {hg.headers.map((h) => {
                const dir = h.column.getIsSorted()
                const Icon =
                  dir === 'asc'
                    ? ArrowUp
                    : dir === 'desc'
                      ? ArrowDown
                      : ArrowUpDown
                return (
                  <TableHead
                    key={h.id}
                    aria-sort={
                      dir === 'asc'
                        ? 'ascending'
                        : dir === 'desc'
                          ? 'descending'
                          : 'none'
                    }
                  >
                    <button
                      type='button'
                      onClick={h.column.getToggleSortingHandler()}
                      className='-ms-1 inline-flex items-center gap-1 rounded px-1 py-0.5 hover:bg-muted focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'
                    >
                      {flexRender(h.column.columnDef.header, h.getContext())}
                      <Icon
                        className='size-3.5 opacity-70'
                        aria-hidden='true'
                      />
                    </button>
                  </TableHead>
                )
              })}
            </TableRow>
          ))}
        </TableHeader>
        <TableBody>
          {table.getRowModel().rows.map((row) => (
            <TableRow
              key={row.id}
              data-state={
                row.original.id === selectedId ? 'selected' : undefined
              }
              className='cursor-pointer'
              onClick={() => onOpen(row.original.id)}
            >
              {row.getVisibleCells().map((cell) => (
                <TableCell key={cell.id}>
                  {cell.column.id === 'name' ? (
                    <button
                      type='button'
                      onClick={(e) => {
                        e.stopPropagation()
                        onOpen(row.original.id)
                      }}
                      className='text-start font-medium underline-offset-2 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'
                    >
                      {flexRender(
                        cell.column.columnDef.cell,
                        cell.getContext()
                      )}
                    </button>
                  ) : (
                    flexRender(cell.column.columnDef.cell, cell.getContext())
                  )}
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}
