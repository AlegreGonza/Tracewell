import { fixtures } from '@/test/fixtures'
import { apiError } from '@/test/handlers'
import { renderRoute, renderWithProviders } from '@/test/render'
import { server } from '@/test/server'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { alertSchema, type Alert, type Beacon } from '@/lib/api/schemas'
import { AlertDetail } from './components/alert-detail'

const alerta: Alert = alertSchema.parse({
  id: 7,
  rule_id: 'beaconing',
  name: 'Conexiones periódicas (posible beaconing)',
  severity: 'medium',
  src_ip: '10.0.0.5',
  dst_ip: '203.0.113.9',
  evidence: {
    events: 10,
    mean_interval_seconds: 60,
    jitter: 0.01,
    destination_port: 443,
    protocol: 'TCP',
  },
})

const beacon = fixtures.beacon as Beacon

const serie = (n: number, gap: number): Partial<Beacon> => ({
  events: n,
  times: Array.from({ length: n }, (_, i) => 1700000000 + i * gap),
  intervals: Array.from({ length: Math.max(n - 1, 0) }, () => gap),
})

const verAnalisis = async () =>
  userEvent.click(
    await screen.findByRole('button', { name: 'Ver el análisis del ritmo' })
  )

const panel = (alert: Alert = alerta) =>
  renderWithProviders(<AlertDetail alert={alert} onClose={() => {}} />, {
    capture: true,
  })

/** Abre el panel de la alerta y pide el análisis, con `patch` sobre la respuesta. */
async function abrir(patch: Partial<Beacon> = {}) {
  const urls: string[] = []
  server.use(
    http.get('/api/alerts/:id/beacon', ({ request }) => {
      const url = new URL(request.url)
      urls.push(url.pathname + url.search)
      return HttpResponse.json({ ...beacon, ...patch })
    })
  )
  await panel()
  await verAnalisis()
  return { urls }
}

const bloque = (name: string) => screen.findByRole('region', { name })
const grafico = (name: RegExp) => screen.findByRole('img', { name })
const marcas = (el: ParentNode, mark: string) =>
  el.querySelectorAll(`[data-mark="${mark}"]`)

describe('¿Por qué parece un beacon?', () => {
  it('pide el análisis por el id de la alerta, recién al abrirlo', async () => {
    const { urls } = await abrir()

    await bloque('En toda la captura')

    expect(urls).toEqual(['/api/alerts/7/beacon'])
  })

  it.each([
    ['otra regla', { distinct_ports: 15 }],
    ['evidencia con tipos que no son', { ...alerta.evidence, jitter: 'x' }],
  ])('no se ofrece con %s', async (_caso, evidence) => {
    await panel({ ...alerta, evidence })

    await screen.findByText('Evidencia')

    expect(screen.queryByText('¿Por qué parece un beacon?')).toBeNull()
  })

  it('separa lo que vio al alertar de lo que se ve en toda la captura', async () => {
    await abrir()

    const total = await bloque('En toda la captura')

    expect(await bloque('Cuando alertó')).toHaveTextContent('0,008')
    expect(total).toHaveTextContent('0,017')
    expect(total).toHaveTextContent('el ritmo se sostiene')
  })

  it('explica mediana, MAD y el límite, y no presenta el ritmo como prueba', async () => {
    await abrir()

    await bloque('En toda la captura')

    expect(screen.getByText(/desviación absoluta mediana/)).toBeVisible()
    expect(screen.getByText(/como mucho 0,2/)).toBeVisible()
    expect(screen.getByText(/no prueba que haya malware/)).toBeVisible()
    expect(screen.getByText(/jitter alto puede esconder/)).toBeVisible()
    expect(screen.queryByText(/datos están recortados/)).toBeNull()
  })

  it('con pocos datos no afirma que haya ni que falte ritmo', async () => {
    await abrir({
      ...serie(1, 0),
      median: null,
      mad: null,
      ratio: null,
      mean: null,
      histogram: [],
      at_alert: null,
      regular: null,
    })

    const total = await bloque('En toda la captura')

    expect(total).toHaveTextContent('pocos datos')
    expect(total).not.toHaveTextContent(/se sostiene/)
    expect(await bloque('Cuando alertó')).toHaveTextContent('No hay datos')
    expect(screen.getByText(/no hay esperas para dibujar/i)).toBeVisible()
  })

  it('con regular=false dice que el ritmo no se sostiene', async () => {
    await abrir({ regular: false, ratio: 0.8 })

    const total = await bloque('En toda la captura')

    expect(total).toHaveTextContent('el ritmo no se sostiene')
  })

  it('los dos gráficos tienen nombre accesible y marcan la mediana', async () => {
    await abrir()

    const cuando = await grafico(/Cuándo se conectó/)
    const espera = await grafico(/Cuánto esperó/)

    expect(marcas(cuando, 'time')).toHaveLength(4)
    expect(marcas(espera, 'bar')).toHaveLength(3)
    expect(marcas(espera, 'median')).toHaveLength(1)
    expect(espera).toHaveAccessibleName(/mediana 60 s/)
  })

  it.each([
    ['sin conexiones', serie(0, 0), 0],
    ['con una sola conexión', serie(1, 0), 1],
    ['con intervalos en cero', { ...serie(3, 0), median: 0 }, 3],
    ['con 1000 conexiones', serie(1000, 60), 1000],
  ])('dibuja %s sin valores rotos', async (_caso, patch, total) => {
    await abrir({ histogram: [{ from: 60, to: 60, count: 999 }], ...patch })

    await bloque('En toda la captura')

    expect(marcas(document, 'time')).toHaveLength(total)
    expect(document.body.innerHTML).not.toMatch(/NaN|Infinity/)
  })

  it('con muchas esperas usa el histograma y lo da también en tabla', async () => {
    await abrir({
      ...serie(200, 60),
      histogram: [
        { from: 59, to: 60, count: 150 },
        { from: 60, to: 61, count: 49 },
      ],
    })

    const espera = await grafico(/Cuánto esperó/)
    await userEvent.click(screen.getByText('Ver los datos en tabla'))

    expect(marcas(espera, 'bar')).toHaveLength(2)
    expect(
      screen.getByRole('table', { name: 'Esperas agrupadas por tramo' })
    ).toHaveTextContent('150')
  })

  it('la tabla tiene tope de filas y lo dice', async () => {
    await abrir(serie(150, 60))
    await bloque('En toda la captura')

    await userEvent.click(screen.getByText('Ver los datos en tabla'))

    const tabla = screen.getByRole('table', { name: 'Conexiones y esperas' })
    expect(within(tabla).getAllByRole('row')).toHaveLength(101)
    expect(screen.getByText(/primeras 100 de 150/)).toBeVisible()
  })

  // events es lo analizado (igual a times), no el total de la captura
  it('con datos recortados no da lo analizado por el total de la captura', async () => {
    await abrir({ ...serie(1000, 60), truncated: true })

    const aviso = await screen.findByText(/datos están recortados/)

    expect(aviso).toHaveTextContent(/1\.?000 intentos de conexión/)
    expect(aviso).toHaveTextContent('puede haber más')
    expect(aviso).toHaveTextContent(
      /«En toda la captura».*solo de lo analizado/
    )
  })

  it('enlaza a las conexiones y permite copiar el filtro', async () => {
    await abrir()

    const link = await screen.findByRole('link', { name: 'Ver conexiones' })
    await userEvent.click(
      screen.getByRole('button', { name: 'Copiar filtro de estas conexiones' })
    )

    expect(link.getAttribute('href')).toContain('/capturas/sesiones')
    expect(link.getAttribute('href')).toContain('port=443')
    expect(screen.getByText(beacon.wireshark_filter)).toBeVisible()
  })

  it.each([
    [404, 'no hay conversaciones para esa alerta'],
    [409, 'no hay una captura analizada'],
    [422, 'la alerta no es de beaconing'],
  ])(
    'un error %i se muestra con opción de reintentar',
    async (status, detail) => {
      server.use(
        http.get('/api/alerts/:id/beacon', () => apiError(status, detail))
      )
      await panel()

      await verAnalisis()

      expect(await screen.findByText('No se pudo cargar')).toBeVisible()
      expect(screen.getAllByText(detail)[0]).toBeVisible()
      expect(screen.getByRole('button', { name: 'Reintentar' })).toBeVisible()
    }
  )
})

describe('Selección de alerta por id', () => {
  // Dos alertas de la misma regla, con ids que no coinciden con su posición
  const repetidas = [
    { ...fixtures.alerts[1], id: 41, description: 'la de arriba' },
    { ...fixtures.alerts[1], id: 12, description: 'la de abajo' },
  ]
  const abrirRuta = (query: string) => {
    server.use(http.get('/api/alerts', () => HttpResponse.json(repetidas)))
    return renderRoute(`/capturas/alertas${query}`, { capture: true })
  }

  it('al elegir una fila la URL guarda su id', async () => {
    const { router } = await abrirRuta('')

    const botones = await screen.findAllByRole('button', {
      name: 'Escaneo de puertos',
    })
    await userEvent.click(botones[1])

    expect(await screen.findByRole('dialog')).toHaveTextContent('la de abajo')
    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({ alerta: 12 })
    )
  })

  it.each([
    ['por id', '?alerta=12', 'la de abajo'],
    ['con el formato viejo regla', '?alerta=port_scan', 'la de arriba'],
    ['con el formato viejo regla#n', '?alerta=port_scan%231', 'la de abajo'],
  ])('un enlace %s abre la alerta', async (_caso, query, texto) => {
    await abrirRuta(query)

    expect(await screen.findByRole('dialog')).toHaveTextContent(texto)
  })
})
