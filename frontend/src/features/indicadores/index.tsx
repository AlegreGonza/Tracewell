import { useState } from 'react'
import { Trash2 } from 'lucide-react'
import { useClearIocs, useLoadIocs } from '@/lib/api/mutations'
import { useIocs } from '@/lib/api/queries'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Page } from '@/components/page'
import { QueryBoundary } from '@/components/query-boundary'
import { SectionNav } from '@/components/section-nav'
import { CardSkeleton } from '@/components/skeletons'
import { DerivedIndicators } from './components/derived-table'
import { IocStatus } from './components/ioc-status'
import { IpDatabaseCard } from './components/ip-database-card'
import { LocalFileForm } from './components/local-file-form'

const FORMATS = [
  ['Texto', 'Un indicador por línea (IP, red CIDR o dominio).'],
  ['CSV', 'Con una columna llamada value.'],
  ['STIX 2.1', 'Un archivo .json con indicadores de tipo STIX.'],
] as const

/** Indicadores de compromiso (IOC): cargar una lista, ver coincidencias y descartarla. */
export function Indicadores() {
  const iocs = useIocs()
  const load = useLoadIocs()
  const clear = useClearIocs()
  const [confirming, setConfirming] = useState(false)

  return (
    <Page
      title='Indicadores (IOC)'
      description='Lista de indicadores de compromiso contra la captura.'
    >
      <SectionNav />
      <div className='space-y-6'>
        <Card>
          <CardHeader>
            <CardTitle>Indicadores sacados de las alertas</CardTitle>
          </CardHeader>
          <CardContent>
            <DerivedIndicators />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Cargar una lista</CardTitle>
            <CardDescription>
              Elegí el archivo con «Examinar…» (se autoriza solo ese archivo) o
              escribí su ruta si está en Descargas. Extensiones: .txt, .csv,
              .json, .stix o .ioc. Formatos aceptados:
            </CardDescription>
          </CardHeader>
          <CardContent className='space-y-4'>
            <ul className='grid gap-2 text-sm sm:grid-cols-3'>
              {FORMATS.map(([name, hint]) => (
                <li key={name} className='rounded-md border p-2'>
                  <span className='font-medium'>{name}</span>
                  <span className='block text-muted-foreground'>{hint}</span>
                </li>
              ))}
            </ul>
            <LocalFileForm
              id='ioc-path'
              label='Ruta del archivo de indicadores'
              placeholder='C:\Users\usuario\Descargas\indicadores.txt'
              submitLabel='Cargar lista'
              errorTitle='No se pudo cargar la lista'
              browseName='Examinar… lista de indicadores'
              load={load}
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader className='flex-row items-start justify-between gap-2'>
            <div className='space-y-1'>
              <CardTitle>Coincidencias</CardTitle>
              <CardDescription>
                Qué tanto de la captura coincide con la lista cargada.
              </CardDescription>
            </div>
            {iocs.data?.loaded && (
              <Button
                variant='outline'
                size='sm'
                onClick={() => setConfirming(true)}
              >
                <Trash2 aria-hidden /> Limpiar lista
              </Button>
            )}
          </CardHeader>
          <CardContent>
            <QueryBoundary query={iocs} skeleton={<CardSkeleton />}>
              {(status) => <IocStatus status={status} />}
            </QueryBoundary>
          </CardContent>
        </Card>

        <IpDatabaseCard />
      </div>

      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title='¿Limpiar la lista de indicadores?'
        desc='Se descarta la lista cargada y las marcas de coincidencia desaparecen de la captura. El archivo original no se toca.'
        confirmText='Limpiar lista'
        cancelBtnText='Cancelar'
        destructive
        isLoading={clear.isPending}
        handleConfirm={() =>
          clear.mutate(undefined, { onSettled: () => setConfirming(false) })
        }
      />
    </Page>
  )
}
