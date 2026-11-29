import { fixtures } from '@/test/fixtures'
import { apiError } from '@/test/handlers'
import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { toast } from 'sonner'
import { describe, expect, it, vi } from 'vitest'

const WAIT = { timeout: 3000 }
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms))

const job = (state: string, extra: Record<string, unknown> = {}) => ({
  job_id: 'j1',
  state,
  packets: 12000,
  bytes_read: 250,
  total_bytes: 1000,
  error: null,
  summary: null,
  ...extra,
})
const done = () =>
  job('done', { summary: { ...fixtures.capture, source: 'nuevo.pcap' } })

/** Trabajo simulado: `reply` decide cada sondeo; cuenta POST, GET, DELETE y solapes. */
function fakeJob(
  reply: () => ReturnType<typeof job> = () => job('running'),
  getDelay = 0
) {
  const calls = { post: 0, get: 0, delete: 0, inFlight: 0, maxInFlight: 0 }
  server.use(
    http.post('/api/analyze/jobs', () => {
      calls.post += 1
      return HttpResponse.json({ job_id: 'j1' }, { status: 202 })
    }),
    http.get('/api/analyze/jobs/j1', async () => {
      calls.get += 1
      calls.maxInFlight = Math.max(calls.maxInFlight, ++calls.inFlight)
      await delay(getDelay)
      calls.inFlight -= 1
      return HttpResponse.json(reply())
    }),
    http.delete('/api/analyze/jobs/j1', () => {
      calls.delete += 1
      return HttpResponse.json(job('cancelled'))
    })
  )
  return calls
}

async function open(options: Parameters<typeof renderRoute>[1] = {}) {
  const user = userEvent.setup()
  const view = await renderRoute('/', options)
  const input = await screen.findByLabelText(/Ruta del archivo/)
  await user.type(input, 'nuevo.pcap')
  return { user, ...view }
}
const analyzeButton = () => screen.getByRole('button', { name: 'Analizar' })
const cancelButton = () =>
  screen.getByRole('button', { name: 'Cancelar análisis' })
const bar = () => screen.findByRole('progressbar', {}, WAIT)
const packetsRead = () => screen.findByText(/12\.000 paquetes leídos/, {}, WAIT)

describe('abrir un archivo con progreso', () => {
  it('muestra porcentaje leído, paquetes, tiempo y Cancelar', async () => {
    fakeJob()
    const { user } = await open()

    await user.click(analyzeButton())

    await packetsRead()
    expect(await bar()).toHaveAttribute('aria-valuenow', '25')
    expect(screen.getByText(/Tiempo transcurrido/)).toBeInTheDocument()
    expect(cancelButton()).toBeEnabled()
    expect(analyzeButton()).toBeDisabled()
    expect(screen.getByRole('button', { name: /Modo demo/ })).toBeDisabled()
  })

  it('el tiempo transcurrido avanza', async () => {
    fakeJob()
    const { user } = await open()

    await user.click(analyzeButton())

    expect(
      await screen.findByText(/Tiempo transcurrido: [1-9] s/, {}, WAIT)
    ).toBeInTheDocument()
  })

  it.each([
    ['sin total no inventa un porcentaje', 0, 0, null],
    ['no pasa de 100', 1500, 1000, '100'],
  ])('la barra %s', async (_caso, read, total, expected) => {
    fakeJob(() => job('running', { bytes_read: read, total_bytes: total }))
    const { user } = await open()

    await user.click(analyzeButton())
    await packetsRead()

    expect((await bar()).getAttribute('aria-valuenow')).toBe(expected)
  })

  it('al terminar carga la captura, navega a las alertas y deja de sondear', async () => {
    const calls = fakeJob(done)
    const { user, router } = await open()

    await user.click(analyzeButton())

    await waitFor(
      () => expect(router.state.location.pathname).toBe('/capturas/alertas'),
      WAIT
    )
    expect(await screen.findByText('nuevo.pcap')).toBeInTheDocument()
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument()
    await pause(1100)
    expect(calls.get).toBe(1)
  })

  it('en otra sección sigue el progreso sin cancelar y al terminar no saca al usuario', async () => {
    let finished = false
    const calls = fakeJob(() => (finished ? done() : job('running')))
    const spy = vi.spyOn(toast, 'success')
    const { user, router } = await open()
    await user.click(analyzeButton())
    await bar()

    await router.navigate({ to: '/capturas/alertas' })

    expect(await bar()).toBeInTheDocument()
    expect(calls.delete).toBe(0)
    finished = true
    await waitFor(() => expect(spy).toHaveBeenCalled(), WAIT)
    expect(await screen.findByText('nuevo.pcap')).toBeInTheDocument()
    expect(router.state.location.pathname).toBe('/capturas/alertas')
  })

  it('Cancelar avisa, conserva la captura anterior y deja de sondear', async () => {
    const calls = fakeJob()
    const { user, router } = await open({ capture: true })
    await user.click(analyzeButton())
    await packetsRead()

    await user.click(cancelButton())

    expect(
      await screen.findByText(/Análisis cancelado/, {}, WAIT)
    ).toBeInTheDocument()
    expect(calls.delete).toBe(1)
    expect(screen.getByText('demo.pcap')).toBeInTheDocument()
    expect(router.state.location.pathname).toBe('/')
    expect(analyzeButton()).toBeEnabled()
    const polled = calls.get
    await pause(1100)
    expect(calls.get).toBe(polled)
    await user.click(screen.getByRole('button', { name: 'Cerrar aviso' }))
    expect(screen.queryByText(/Análisis cancelado/)).not.toBeInTheDocument()
  })

  it('un error del análisis se muestra, conserva la captura y deja de sondear', async () => {
    const calls = fakeJob(() => job('error', { error: 'archivo dañado' }))
    const { user, router } = await open({ capture: true })

    await user.click(analyzeButton())

    expect(
      await screen.findByText(/archivo dañado/, {}, WAIT)
    ).toBeInTheDocument()
    expect(screen.getByText('demo.pcap')).toBeInTheDocument()
    expect(router.state.location.pathname).toBe('/')
    await pause(1100)
    expect(calls.get).toBe(1)
  })

  it('si el backend ya no conoce el trabajo, lo avisa y permite reintentar', async () => {
    fakeJob()
    server.use(
      http.get('/api/analyze/jobs/j1', () => apiError(404, 'job desconocido'))
    )
    const { user } = await open()

    await user.click(analyzeButton())

    expect(
      await screen.findByText(/ya no tiene este análisis/, {}, WAIT)
    ).toBeInTheDocument()
    expect(analyzeButton()).toBeEnabled()
  })

  it('si falla un sondeo se detiene y «Volver a consultar» lo retoma', async () => {
    fakeJob()
    let failing = true
    let gets = 0
    server.use(
      http.get('/api/analyze/jobs/j1', () => {
        gets += 1
        return failing
          ? apiError(500, 'error interno')
          : HttpResponse.json(job('running'))
      })
    )
    const { user } = await open()
    await user.click(analyzeButton())
    await screen.findByText(/No se pudo consultar el avance/, {}, WAIT)
    await pause(1100)
    expect(gets).toBe(1)

    failing = false
    await user.click(screen.getByRole('button', { name: 'Volver a consultar' }))

    await waitFor(() => expect(gets).toBeGreaterThan(2), WAIT)
    expect(
      screen.queryByText(/No se pudo consultar el avance/)
    ).not.toBeInTheDocument()
  })

  it('un sondeo lento no se solapa con el siguiente', async () => {
    const calls = fakeJob(undefined, 1200)
    const { user } = await open()

    await user.click(analyzeButton())
    await pause(2200)

    expect(calls.get).toBeGreaterThanOrEqual(1)
    expect(calls.maxInFlight).toBe(1)
  })

  it('al desmontar la app deja de sondear', async () => {
    const calls = fakeJob()
    const { user, unmount } = await open()
    await user.click(analyzeButton())
    await packetsRead()

    unmount()
    const polled = calls.get
    await pause(1100)

    expect(calls.get).toBe(polled)
  })

  it('el doble clic lanza un solo trabajo', async () => {
    const calls = fakeJob()
    const { user } = await open()

    await user.dblClick(analyzeButton())
    await packetsRead()

    expect(calls.post).toBe(1)
  })

  it('al recargar a mitad del análisis retoma el progreso', async () => {
    const calls = fakeJob()
    const first = await open()
    await first.user.click(analyzeButton())
    await packetsRead()
    first.unmount()

    await renderRoute('/')

    await packetsRead()
    expect(calls.post).toBe(1)
  })

  it('un estado guardado ilegible no rompe la pantalla', async () => {
    window.sessionStorage.setItem('tracewell:analyze-job', '{roto')

    await renderRoute('/')

    expect(await screen.findByLabelText(/Ruta del archivo/)).toBeEnabled()
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument()
  })
})
