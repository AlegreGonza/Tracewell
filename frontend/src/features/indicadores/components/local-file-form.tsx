import { useState } from 'react'
import { FolderOpen, Loader2, Upload } from 'lucide-react'
import { toast } from 'sonner'
import { ApiError } from '@/lib/api/client'
import { errorMessage } from '@/lib/api/errors'
import { useNativePicker } from '@/hooks/use-native-picker'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

type Load = {
  mutate: (path: string, options: { onSuccess: () => void }) => void
  isPending: boolean
  isError: boolean
  error: unknown
}

/** Ruta (o «Examinar…») de un archivo local que el backend lee y carga. */
export function LocalFileForm({
  id,
  label,
  placeholder,
  submitLabel,
  errorTitle,
  browseName,
  load,
}: {
  id: string
  label: string
  placeholder: string
  submitLabel: string
  errorTitle: string
  /** Nombre accesible de «Examinar…»: hay más de un formulario en la pantalla. */
  browseName: string
  load: Load
}) {
  const [path, setPath] = useState('')
  const pickFile = useNativePicker()
  const send = (value: string) =>
    load.mutate(value, { onSuccess: () => setPath('') })

  async function browse() {
    if (!pickFile) return
    try {
      const picked = await pickFile()
      if (typeof picked === 'string' && picked) {
        setPath(picked)
        send(picked)
      }
    } catch (e) {
      toast.error(
        errorMessage(e) || 'No se pudo abrir el selector de archivos.'
      )
    }
  }

  // 409: hay otra carga en curso; no es que el archivo esté mal
  const busy = load.error instanceof ApiError && load.error.status === 409

  return (
    <>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          if (path.trim()) send(path.trim())
        }}
        className='flex flex-wrap items-end gap-2'
      >
        <div className='min-w-0 flex-1 basis-64 space-y-1.5'>
          <Label htmlFor={id}>{label}</Label>
          <Input
            id={id}
            value={path}
            onChange={(e) => setPath(e.target.value)}
            placeholder={placeholder}
            disabled={load.isPending}
            autoComplete='off'
            spellCheck={false}
          />
        </div>
        <Button type='submit' disabled={load.isPending || !path.trim()}>
          {load.isPending ? (
            <Loader2 className='animate-spin' aria-hidden />
          ) : (
            <Upload aria-hidden />
          )}
          {submitLabel}
        </Button>
        {pickFile && (
          <Button
            type='button'
            variant='outline'
            onClick={() => void browse()}
            disabled={load.isPending}
            aria-label={browseName}
          >
            <FolderOpen aria-hidden /> Examinar…
          </Button>
        )}
      </form>
      {load.isError && (
        <Alert variant={busy ? 'default' : 'destructive'} role='alert'>
          <AlertTitle>{errorTitle}</AlertTitle>
          <AlertDescription>{errorMessage(load.error)}</AlertDescription>
        </Alert>
      )}
    </>
  )
}
