import { useState } from 'react'
import { Trash2 } from 'lucide-react'
import { useClearIpDatabase, useLoadIpDatabase } from '@/lib/api/mutations'
import { useIpDatabase } from '@/lib/api/queries'
import { type IpDatabase } from '@/lib/api/schemas'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { EmptyState } from '@/components/empty-state'
import { GeoNotes } from '@/components/geo'
import { QueryBoundary } from '@/components/query-boundary'
import { CardSkeleton } from '@/components/skeletons'
import { LocalFileForm } from './local-file-form'

const FIELD_NAMES: Record<string, string> = {
  asn: 'ASN',
  country: 'país',
  org: 'organización',
}

function Status({ status }: { status: IpDatabase }) {
  if (!status.loaded) {
    return (
      <EmptyState title='Sin base cargada'>
        Es opcional. Sin una base no se muestra país ni red de ninguna IP.
      </EmptyState>
    )
  }
  return (
    <div className='space-y-2 text-sm'>
      <p>
        Base cargada:{' '}
        <Badge
          variant='secondary'
          className='font-mono break-all whitespace-normal'
        >
          {status.source}
        </Badge>
      </p>
      <p role='status'>
        {status.ranges.toLocaleString('es-AR')} rangos. Datos que aporta:{' '}
        {status.fields.map((f) => FIELD_NAMES[f] ?? f).join(', ')}.
      </p>
      <GeoNotes />
    </div>
  )
}

/** Base local de ASN y país: cargar, ver su estado y quitarla. */
export function IpDatabaseCard() {
  const database = useIpDatabase()
  const load = useLoadIpDatabase()
  const clear = useClearIpDatabase()
  const [confirming, setConfirming] = useState(false)

  return (
    <Card>
      <CardHeader className='flex-row flex-wrap items-start justify-between gap-2'>
        <div className='space-y-1'>
          <CardTitle>Base de ASN y país (opcional)</CardTitle>
          <CardDescription>
            Un archivo .csv o .tsv descomprimido (formatos de IPtoASN o DB-IP).
            Se lee en este equipo: no se consulta ningún servicio. Con
            «Examinar…» se autoriza solo ese archivo; una ruta escrita tiene que
            estar en Descargas.
          </CardDescription>
        </div>
        {database.data?.loaded && (
          <Button
            variant='outline'
            size='sm'
            onClick={() => setConfirming(true)}
          >
            <Trash2 aria-hidden /> Quitar base
          </Button>
        )}
      </CardHeader>
      <CardContent className='space-y-4'>
        <LocalFileForm
          id='ipdb-path'
          label='Ruta de la base de ASN y país'
          placeholder='C:\Users\usuario\Descargas\ip2asn.tsv'
          submitLabel='Cargar base'
          errorTitle='No se pudo cargar la base'
          browseName='Examinar… base de ASN y país'
          load={load}
        />
        {load.isPending && (
          <p role='status' className='text-sm text-muted-foreground'>
            Cargando la base. Una base grande tarda unos segundos.
          </p>
        )}
        <QueryBoundary query={database} skeleton={<CardSkeleton />}>
          {(status) => <Status status={status} />}
        </QueryBoundary>
      </CardContent>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title='¿Quitar la base de ASN y país?'
        desc='Dejan de mostrarse el país y la red de las IP. El archivo original no se toca.'
        confirmText='Quitar base'
        cancelBtnText='Cancelar'
        destructive
        isLoading={clear.isPending}
        handleConfirm={() =>
          clear.mutate(undefined, { onSettled: () => setConfirming(false) })
        }
      />
    </Card>
  )
}
