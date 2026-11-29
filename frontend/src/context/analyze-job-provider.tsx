// Análisis de un archivo en segundo plano. Vive en el marco de la app: cambiar de sección no
// pierde el avance ni cancela. El id se guarda en sessionStorage para retomarlo al recargar.
import { createContext, useContext, useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useRouter } from '@tanstack/react-router'
import { toast } from 'sonner'
import { api, ApiError } from '@/lib/api/client'
import { errorMessage } from '@/lib/api/errors'
import { useDropCaptureData, useSyncCapture } from '@/lib/api/mutations'
import { type AnalyzeJob } from '@/lib/api/schemas'
import { useCapture } from '@/context/capture-provider'

const STORAGE_KEY = 'tracewell:analyze-job'
const POLL_MS = 500

type StoredJob = { id: string; startedAt: number }

function readStored(): StoredJob | null {
  try {
    const job = JSON.parse(window.sessionStorage.getItem(STORAGE_KEY) ?? 'null')
    const valid =
      typeof job?.id === 'string' && typeof job.startedAt === 'number'
    return valid ? job : null
  } catch {
    return null
  }
}

function store(job: StoredJob | null) {
  try {
    if (job) window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(job))
    else window.sessionStorage.removeItem(STORAGE_KEY)
  } catch {
    /* sin almacenamiento: solo se pierde el retomar al recargar */
  }
}

const jobKey = (jobId: string | undefined) => ['analyze-job', jobId] as const

export type AnalyzePhase =
  | { name: 'idle' }
  | { name: 'running' }
  | { name: 'cancelled' }
  /** El backend lo descartó solo: otra carga o un cierre posterior lo reemplazó. */
  | { name: 'superseded' }
  | { name: 'error'; message: string }

function phaseOf(data: AnalyzeJob | undefined, lost: boolean): AnalyzePhase {
  if (lost) {
    return {
      name: 'error',
      message:
        'El backend ya no tiene este análisis (puede haberse reiniciado). Volvé a abrir el archivo.',
    }
  }
  if (!data || data.state === 'running') return { name: 'running' }
  if (data.state === 'cancelled') return { name: 'cancelled' }
  if (data.state === 'done' && data.summary) return { name: 'idle' }
  return {
    name: 'error',
    message: data.error ?? 'El análisis terminó sin devolver un resultado.',
  }
}

function useAnalyzeJobState() {
  const queryClient = useQueryClient()
  const router = useRouter()
  const { setCapture } = useCapture()
  const drop = useDropCaptureData()
  const sync = useSyncCapture()
  const [job, setJob] = useState(readStored)
  const starting = useRef(false) // frena el doble clic antes del próximo render
  const loaded = useRef<string | null>(null)

  const start = useMutation({
    mutationFn: (path: string) => api.startAnalyzeJob(path),
    onSuccess: ({ job_id }) => {
      const next = { id: job_id, startedAt: Date.now() }
      store(next)
      setJob(next)
    },
    onSettled: () => {
      starting.current = false
    },
  })

  // TanStack Query no lanza otro sondeo mientras el anterior sigue en vuelo.
  const query = useQuery({
    queryKey: jobKey(job?.id),
    queryFn: ({ signal }) => api.analyzeJob(job!.id, signal),
    enabled: job !== null,
    refetchInterval: ({ state }) => {
      const ended = state.data && state.data.state !== 'running'
      return state.status === 'error' || ended ? false : POLL_MS
    },
    refetchIntervalInBackground: true,
    gcTime: 0,
    meta: { silent: true }, // el panel de avance muestra su propio error
  })

  const cancel = useMutation({
    mutationFn: (jobId: string) => api.cancelAnalyzeJob(jobId),
    onSuccess: async (result, jobId) => {
      // Un sondeo en vuelo no debe pisar el estado que devolvió la cancelación
      await queryClient.cancelQueries({ queryKey: jobKey(jobId) })
      queryClient.setQueryData(jobKey(jobId), result)
    },
  })

  const data = job ? query.data : undefined
  const lost = query.error instanceof ApiError && query.error.status === 404
  // Cancelado sin pedirlo desde acá: jobs.py lo hace cuando se aplica otra carga
  const superseded = data?.state === 'cancelled' && cancel.variables !== job?.id
  const phase: AnalyzePhase = start.isPending
    ? { name: 'running' }
    : superseded
      ? { name: 'superseded' }
      : job
        ? phaseOf(data, lost)
        : { name: 'idle' }
  const ended = lost || (data !== undefined && data.state !== 'running')
  const summary = data?.state === 'done' ? data.summary : null

  useEffect(() => {
    if (ended) store(null)
  }, [ended])

  useEffect(() => {
    if (superseded) void sync()
  }, [superseded, sync])

  useEffect(() => {
    if (!job || !summary || loaded.current === job.id) return
    loaded.current = job.id
    drop()
    setCapture(summary)
    const goToAlerts = () => void router.navigate({ to: '/capturas/alertas' })
    // Si el usuario se fue a otra sección, se le avisa en vez de sacarlo de ahí
    if (router.state.location.pathname === '/') goToAlerts()
    else {
      toast.success('Análisis terminado', {
        action: { label: 'Ver alertas', onClick: goToAlerts },
      })
    }
  }, [job, summary, drop, setCapture, router])

  return {
    phase,
    busy: phase.name === 'running',
    /** Avance del trabajo en curso (undefined hasta el primer sondeo). */
    progress: data,
    startedAt: job?.startedAt ?? null,
    pollError:
      phase.name === 'running' && query.isError
        ? errorMessage(query.error)
        : null,
    start: (path: string) => {
      if (starting.current || phase.name === 'running') return
      starting.current = true
      store(null)
      setJob(null)
      start.mutate(path)
    },
    cancel: () => {
      if (job) cancel.mutate(job.id)
    },
    canCancel: job !== null && !cancel.isPending,
    retry: () => void query.refetch(),
    dismiss: () => setJob(null),
  }
}

const AnalyzeJobContext = createContext<ReturnType<
  typeof useAnalyzeJobState
> | null>(null)

export function AnalyzeJobProvider({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <AnalyzeJobContext value={useAnalyzeJobState()}>
      {children}
    </AnalyzeJobContext>
  )
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAnalyzeJob() {
  const ctx = useContext(AnalyzeJobContext)
  if (!ctx) {
    throw new Error('useAnalyzeJob debe usarse dentro de AnalyzeJobProvider')
  }
  return ctx
}
