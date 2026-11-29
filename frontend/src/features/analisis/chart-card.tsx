import { useId, type ReactNode } from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { HelpTip } from '@/components/help-tip'
import { ReadingNotes } from '@/components/reading-notes'

type ChartCardProps = {
  title: string
  /** Tema de lib/help para los términos del gráfico. */
  help: string
  /** Qué pregunta responde y qué mirar. */
  look: string
  /** Qué NO se puede concluir con el gráfico. */
  notProve: string
  /** Mensaje del estado vacío; null = hay datos. */
  empty: string | null
  table: { head: string[]; rows: ReactNode[][] }
  children: ReactNode
}

/** Marco de cada gráfico: título, explicación, vacío propio y tabla plegada. */
export function ChartCard({
  title,
  help,
  look,
  notProve,
  empty,
  table,
  children,
}: ChartCardProps) {
  const titleId = useId()
  return (
    <section aria-labelledby={titleId} className='min-w-0'>
      <Card className='h-full gap-3'>
        <CardHeader className='px-4 sm:px-6'>
          <CardTitle className='flex items-center gap-1'>
            <h2 id={titleId}>{title}</h2>
            <HelpTip topic={help} />
          </CardTitle>
        </CardHeader>
        <CardContent className='space-y-3 px-4 sm:px-6'>
          <ReadingNotes look={look} notProve={notProve} />
          {empty === null ? (
            <>
              {children}
              <DataTable title={title} {...table} />
            </>
          ) : (
            <p
              data-testid='chart-empty'
              className='rounded-md border border-dashed p-4 text-center text-sm text-muted-foreground'
            >
              {empty}
            </p>
          )}
        </CardContent>
      </Card>
    </section>
  )
}

function DataTable({
  title,
  head,
  rows,
}: ChartCardProps['table'] & { title: string }) {
  return (
    <details className='text-sm'>
      <summary className='cursor-pointer rounded font-medium focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'>
        Ver los datos en tabla
      </summary>
      <div className='mt-2'>
        <Table>
          <caption className='sr-only'>{title}</caption>
          <TableHeader>
            <TableRow>
              {head.map((h) => (
                <TableHead key={h}>{h}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((row, i) => (
              <TableRow key={i}>
                {row.map((cell, j) => (
                  // La 1.ª columna puede traer un nombre larguísimo: se corta.
                  <TableCell
                    key={j}
                    className={
                      j === 0 ? 'min-w-32 break-all whitespace-normal' : ''
                    }
                  >
                    {cell}
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </details>
  )
}
