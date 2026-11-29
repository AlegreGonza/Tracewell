import { Loader2 } from 'lucide-react'
import { api } from '@/lib/api/client'
import { useArtifacts } from '@/lib/api/queries'
import { type Artifacts } from '@/lib/api/schemas'
import { formatBytes, formatEndpoint } from '@/lib/format'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { RequireCapture } from '@/components/empty-capture'
import { EmptyState } from '@/components/empty-state'
import { HelpTip } from '@/components/help-tip'
import { Notice } from '@/components/notice'
import { Page } from '@/components/page'
import { QueryBoundary } from '@/components/query-boundary'
import { ReadingNotes } from '@/components/reading-notes'
import { CopyFilterButton } from '@/features/alertas/components/copy-filter-button'
import { num } from '@/features/analisis/format'
import { DownloadButton } from '@/features/sesiones/components/download-button'
import { issueText, unsupportedText } from './issues'

type Artifact = Artifacts['artifacts'][number]

const MALWARE =
  'Este archivo salió del tráfico capturado y puede ser malware. No lo abras ni lo ejecutes en tu equipo: analizalo en un entorno aislado.'

function Download({ file }: { file: Artifact }) {
  return (
    <DownloadButton
      url={api.artifactBodyUrl(file.id)}
      filename={`${file.safe_name}.bin`}
      label='Descargar'
      confirm={
        file.risky
          ? `Por su contenido puede ejecutar código. ${MALWARE} Si no tenés un entorno aislado, no lo descargues.`
          : MALWARE
      }
      {...(file.risky && {
        confirmTitle: '¡Cuidado! Este archivo puede ejecutar código',
        confirmText: 'Descargar igual',
      })}
    />
  )
}

function Fact({ term, children }: { term: string; children: React.ReactNode }) {
  return (
    <div className='min-w-0'>
      <dt className='text-xs text-muted-foreground'>{term}</dt>
      <dd className='break-words'>{children}</dd>
    </div>
  )
}

function FileCard({ file }: { file: Artifact }) {
  return (
    <li aria-label={file.name} className='space-y-2 rounded-lg border p-3'>
      <h3 className='font-mono text-sm font-semibold break-all'>{file.name}</h3>
      <div className='flex flex-wrap gap-1.5'>
        <Badge variant='outline'>{file.protocol}</Badge>
        <Badge variant='outline'>
          {file.direction === 'subida' ? '↑ Subida' : '↓ Descarga'}
        </Badge>
        <Badge variant={file.complete ? 'secondary' : 'outline'}>
          {file.complete ? 'Completo' : 'Incompleto'}
        </Badge>
        {file.risky && (
          <Badge variant='destructive'>! Puede ejecutar código</Badge>
        )}
      </div>
      <dl className='grid grid-cols-2 gap-2 text-sm lg:grid-cols-5'>
        <Fact term='Cliente'>
          {formatEndpoint(file.client_ip, file.client_port)}
        </Fact>
        <Fact term='Servidor'>
          {formatEndpoint(file.server_ip, file.server_port)}
        </Fact>
        <Fact term={file.complete ? 'Tamaño' : 'Bytes obtenidos'}>
          {formatBytes(file.size)}
          {!file.complete &&
            file.expected_size !== null &&
            ` de ${formatBytes(file.expected_size)} anunciados`}
        </Fact>
        <Fact term='Tipo según el contenido'>{file.kind || 'Sin datos'}</Fact>
        <Fact term='Primer paquete'>#{file.first_packet}</Fact>
      </dl>
      {file.complete ? (
        <div className='space-y-2'>
          {file.sha256 && (
            <>
              <p className='font-mono text-xs break-all'>
                SHA-256: {file.sha256}
              </p>
              <CopyFilterButton
                filter={file.sha256}
                label='Copiar SHA-256'
                name={`Copiar SHA-256 de ${file.name}`}
              />
            </>
          )}
          <Download file={file} />
        </div>
      ) : (
        <div className='text-sm'>
          <p>Sin hash ni descarga, tampoco parcial. Motivos:</p>
          <ul className='list-disc ps-5 text-muted-foreground'>
            {file.issues.map((code) => (
              <li key={code} className='break-words'>
                {issueText(code)}
              </li>
            ))}
          </ul>
        </div>
      )}
    </li>
  )
}

function Results({ data }: { data: Artifacts }) {
  const unsupported = Object.entries(data.unsupported)
  return (
    <div className='space-y-3'>
      {data.capped && (
        <Notice>
          Datos recortados: se llegó a un tope del análisis. Puede haber más
          archivos, o algunos pueden haber quedado incompletos.
        </Notice>
      )}
      {unsupported.length > 0 && (
        <Notice>
          Se vio tráfico que no se puede interpretar; ahí pudo haber archivos:
          <ul className='list-disc ps-5'>
            {unsupported.map(([code, count]) => (
              <li key={code}>
                {unsupportedText(code)}: {num(count)}
              </li>
            ))}
          </ul>
        </Notice>
      )}
      {data.artifacts.length === 0 ? (
        <EmptyState title='No se reconstruyó ningún archivo.'>
          Eso no prueba que no hubo transferencias: solo se buscan FTP (puerto
          21) y SMB2/3 sin cifrar (puerto 445), en lo que la captura alcanzó a
          ver.
        </EmptyState>
      ) : (
        <>
          <p className='text-sm text-muted-foreground'>
            {num(data.artifacts.length)} archivo(s)
          </p>
          <ul aria-label='Archivos reconstruidos' className='space-y-2'>
            {data.artifacts.map((file) => (
              <FileCard key={file.id} file={file} />
            ))}
          </ul>
        </>
      )}
    </div>
  )
}

function ArchivosContent() {
  const query = useArtifacts()
  return (
    <div className='space-y-4'>
      <Alert variant='destructive' role='note'>
        <AlertTitle>Cuidado con lo que descargues</AlertTitle>
        <AlertDescription>
          Cualquiera de estos archivos puede ser malware. Que no esté marcado
          como ejecutable no significa que sea seguro.
        </AlertDescription>
      </Alert>
      <Notice>
        La extracción todavía no se validó con capturas reales (solo con
        capturas de prueba): antes de usar un resultado, verificá el hash contra
        el archivo original o con otra herramienta, como Wireshark.
      </Notice>
      <div className='flex items-center gap-1'>
        <h2 className='text-lg font-semibold'>Qué se pudo reconstruir</h2>
        <HelpTip topic='archivos_transferidos' />
      </div>
      <ReadingNotes
        look='¿Qué archivos viajaron sin cifrar, entre quiénes y en qué sentido? Un archivo completo trae su huella SHA-256 para compararla con otras fuentes.'
        notProve='Que un archivo figure acá no significa que sea malicioso ni que se haya ejecutado. El hash corresponde a lo que se vio en la red, no a cómo quedó guardado en el equipo.'
      />
      <QueryBoundary
        query={query}
        skeleton={
          <p role='status' className='flex items-center gap-2 text-sm'>
            <Loader2
              aria-hidden
              className='size-4 shrink-0 motion-safe:animate-spin'
            />
            Reconstruyendo los archivos… Es una segunda pasada por toda la
            captura y, si es grande, puede tardar.
          </p>
        }
      >
        {(data) => <Results data={data} />}
      </QueryBoundary>
    </div>
  )
}

export function Archivos() {
  return (
    <Page
      title='Archivos transferidos'
      description='Archivos que viajaron por FTP o SMB sin cifrar.'
    >
      <RequireCapture>
        <ArchivosContent />
      </RequireCapture>
    </Page>
  )
}
