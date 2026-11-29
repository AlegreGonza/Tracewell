import { fixtures } from '@/test/fixtures'
import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse, type JsonBodyType } from 'msw'
import { describe, expect, it } from 'vitest'
import { type Capture, type Lateral, type Triage } from '@/lib/api/schemas'

const PATH = '/capturas/triaje'
const triage = fixtures.triage as Triage
const lateral = fixtures.lateral as Lateral

const respond = (path: string, body: JsonBodyType) =>
  server.use(http.get(path, () => HttpResponse.json(body)))

const fail = (path: string) =>
  server.use(
    http.get(path, () =>
      HttpResponse.json({ detail: 'falló' }, { status: 500 })
    )
  )

const ranking = () =>
  screen.findByRole('list', { name: 'Conversaciones ordenadas por puntaje' })

/** Abre la pestaña de movimientos internos. */
async function openLateral() {
  const user = userEvent.setup()
  await renderRoute(PATH, { capture: true })
  await user.click(
    await screen.findByRole('link', { name: 'Movimiento lateral' })
  )
  return user
}

const table = () =>
  screen.findByRole('table', { name: 'Conexiones internas observadas' })
const graph = () => screen.findByRole('group', { name: /^Grafo dirigido/ })

describe('Triaje: marco', () => {
  it('está en el menú lateral', async () => {
    await renderRoute(PATH, { capture: true })

    expect(await screen.findByRole('link', { name: 'Triaje' })).toHaveAttribute(
      'href',
      PATH
    )
  })

  it('se encuentra con la búsqueda de secciones', async () => {
    const user = userEvent.setup()
    const { router } = await renderRoute('/', { capture: true })
    await screen.findByRole('heading', { level: 1, name: 'Abrir captura' })

    await user.keyboard('{Control>}k{/Control}')
    await user.type(
      await screen.findByPlaceholderText(/Escribí una sección/),
      'Triaje'
    )
    await user.keyboard('{Enter}')

    await screen.findByRole('heading', { level: 1, name: 'Triaje' })
    expect(router.state.location.pathname).toBe(PATH)
  })
})

describe('Conversaciones para mirar primero', () => {
  it('dice que no es probabilidad de ataque y que 0 no es seguro', async () => {
    await renderRoute(PATH, { capture: true })
    await ranking()

    expect(screen.getByText(/no es una probabilidad de ataque/i)).toBeVisible()
    expect(
      screen.getByText(/puntaje 0 no significa que sea segura/i)
    ).toBeVisible()
  })

  it('cada fila muestra el puntaje y el detalle dice qué suma cada parte', async () => {
    await renderRoute(PATH, { capture: true })

    const row = within(await ranking()).getByRole('listitem', {
      name: 'Sesión 7',
    })
    const panel = screen.getByRole('region', {
      name: 'Detalle de la conversación',
    })

    expect(row).toHaveTextContent('70 puntos')
    expect(panel).toHaveTextContent('+30')
    expect(panel).toHaveTextContent('Alerta alta: Escaneo de puertos')
    expect(panel).toHaveTextContent('Coincide por equipos, protocolo, puerto')
    expect(panel).toHaveTextContent('+40')
    expect(panel).toHaveTextContent('Indicadores: 203.0.113.9')
  })

  it('dos partes con la misma clave se muestran las dos', async () => {
    const user = userEvent.setup()
    await renderRoute(PATH, { capture: true })
    const row = within(await ranking()).getByRole('listitem', {
      name: 'Sesión 3',
    })

    await user.click(within(row).getByRole('button'))

    const panel = screen.getByRole('region', {
      name: 'Detalle de la conversación',
    })
    expect(panel).toHaveTextContent('Alerta baja: Uno')
    expect(panel).toHaveTextContent('Alerta baja: Dos')
    expect(row).toHaveTextContent('192.168.1.10 → 192.168.1.1')
  })

  it('test_barra_de_composicion_describe_cada_parte_en_texto', async () => {
    await renderRoute(PATH, { capture: true })
    const row = within(await ranking()).getByRole('listitem', {
      name: 'Sesión 7',
    })

    const bar = within(row).getByRole('img', { name: /^De dónde salen/ })

    const item = triage.items.find((i) => i.session_id === 7)!
    expect(bar.querySelectorAll('[data-part]')).toHaveLength(item.parts.length)
    for (const part of item.parts) {
      expect(bar.getAttribute('aria-label')).toContain(
        `${part.label} +${part.points}`
      )
    }
  })

  it('cada fila enlaza a su sesión', async () => {
    await renderRoute(PATH, { capture: true })
    await ranking()

    expect(
      screen.getByRole('link', { name: 'Abrir la sesión 7' })
    ).toHaveAttribute('href', expect.stringContaining('sesion=7'))
  })

  it('los siete pesos están visibles', async () => {
    await renderRoute(PATH, { capture: true })
    await ranking()

    const weights = screen.getByRole('list', { name: 'Cuánto suma cada señal' })

    expect(within(weights).getAllByRole('listitem')).toHaveLength(7)
    expect(weights).toHaveTextContent('Alerta crítica: +40')
  })

  it.each([
    [80, /se muestran 2 de 80 conversaciones con puntaje/i],
    [2, /el análisis llegó al tope de sesiones/i],
  ])('truncated con scored=%i explica qué se recortó', async (scored, text) => {
    respond('/api/triage', { ...triage, scored, truncated: true })
    await renderRoute(PATH, { capture: true })

    expect(await screen.findByText(text)).toBeInTheDocument()
  })

  it('si además se llegó al tope de sesiones, avisa las dos cosas', async () => {
    respond('/api/triage', { ...triage, scored: 80, truncated: true })
    const capture = fixtures.capture as Capture
    await renderRoute(PATH, {
      capture: { ...capture, stats: { ...capture.stats, truncated: true } },
    })

    const note = await screen.findByText(/se muestran 2 de 80/i)

    expect(note).toHaveTextContent(/el análisis llegó al tope de sesiones/i)
  })

  it('sin puntajes lo dice sin afirmar que la captura está limpia', async () => {
    respond('/api/triage', { ...triage, items: [], scored: 0 })
    await renderRoute(PATH, { capture: true })

    expect(
      await screen.findByText(/ninguna conversación sumó puntos/i)
    ).toHaveTextContent(/no significa que la captura esté limpia/i)
    expect(
      screen.getByRole('list', { name: 'Cuánto suma cada señal' })
    ).toBeInTheDocument()
  })

  it('un detalle hostil se muestra como texto', async () => {
    const detail = '<img src=x onerror=alert(1)>'
    const [first] = triage.items
    respond('/api/triage', {
      ...triage,
      items: [{ ...first, parts: [{ ...first.parts[0], detail }] }],
    })
    await renderRoute(PATH, { capture: true })

    await ranking()
    const panel = screen.getByRole('region', {
      name: 'Detalle de la conversación',
    })

    expect(within(panel).getByText(detail)).toBeInTheDocument()
    expect(panel.querySelector('img')).toBeNull()
  })

  it('si la API falla ofrece reintentar', async () => {
    fail('/api/triage')
    await renderRoute(PATH, { capture: true })

    expect(
      await screen.findByRole('button', { name: 'Reintentar' })
    ).toBeInTheDocument()
  })
})

describe('Movimientos internos', () => {
  it('aclara lo que no prueba', async () => {
    await openLateral()
    await table()

    expect(
      screen.getByText(/no prueba cuál fue el primer salto/i)
    ).toBeVisible()
    expect(screen.getByText(/ni que haya un ataque/i)).toBeVisible()
    expect(
      screen.getByText(/empezó a mitad de una conexión, el sentido/i)
    ).toBeVisible()
  })

  it('aclara que un intento sin respuesta o rechazado también cuenta', async () => {
    await openLateral()
    await table()

    expect(
      screen.getByText(/aunque haya sido rechazada o no tenga respuesta/i)
    ).toBeVisible()
  })

  it('dos IPv6 con el mismo prefijo se distinguen y entran en el grafo', async () => {
    const [a, b] = [
      'fd12:3456:789a:bcde:1111:2222:3333:000a',
      'fd12:3456:789a:bcde:1111:2222:3333:000b',
    ]
    respond('/api/lateral', {
      nodes: [{ ip: a }, { ip: b }],
      edges: [{ ...lateral.edges[0], src: a, dst: b }],
      truncated: false,
    })
    await openLateral()

    const labels = [
      ...(await graph()).querySelectorAll('[data-node] text'),
    ].map((t) => t.firstChild!.textContent!)

    expect(new Set(labels).size).toBe(2)
    // Más de 19 letras monoespaciadas no entran a los costados del dibujo.
    for (const label of labels) expect(label.length).toBeLessThanOrEqual(19)
  })

  it('dibuja el grafo y lo equivale en una tabla', async () => {
    await openLateral()

    expect(await graph()).toHaveAccessibleName(
      'Grafo dirigido: 3 equipos y 3 flechas'
    )
    expect(within(await table()).getAllByRole('row')).toHaveLength(4)
  })

  it('al elegir una flecha con teclado muestra su paso y qué no prueba', async () => {
    const user = await openLateral()
    const svg = await graph()

    within(svg as HTMLElement)
      .getByRole('button', { name: /^Paso 3: 10\.0\.0\.2 hacia 10\.0\.0\.3/ })
      .focus()
    await user.keyboard('{Enter}')

    const detail = screen.getByRole('region', { name: 'Flecha elegida' })
    expect(detail).toHaveTextContent('Paso 3: 10.0.0.2 → 10.0.0.3 · SSH 22')
    expect(detail).toHaveTextContent(/no demuestra que una misma persona/)
  })

  it('cada arista etiqueta la primera conexión observada y enlaza a su sesión', async () => {
    await openLateral()

    const link = within(await table()).getByRole('link', {
      name: 'Primera conexión observada de 10.0.0.1 a 10.0.0.2 por SMB: sesión 4',
    })

    expect(link).toHaveAttribute('href', expect.stringContaining('sesion=4'))
    expect(link).toHaveTextContent('22:13:20.000 UTC')
  })

  it('filtrar por servicio cambia el grafo y la tabla', async () => {
    const user = await openLateral()
    await table()

    await user.selectOptions(screen.getByLabelText('Servicio'), 'SSH')

    expect(await graph()).toHaveAccessibleName(
      'Grafo dirigido: 2 equipos y 1 flecha'
    )
    const rows = within(await table()).getAllByRole('row')
    expect(rows).toHaveLength(2)
    expect(rows[1]).toHaveTextContent('10.0.0.3')
  })

  it('con 200 equipos y 500 aristas acota el grafo, avisa y pagina la tabla', async () => {
    const ip = (i: number) => `10.0.0.${i}`
    respond('/api/lateral', {
      nodes: Array.from({ length: 200 }, (_, i) => ({ ip: ip(i) })),
      edges: Array.from({ length: 500 }, (_, i) => ({
        ...lateral.edges[0],
        src: ip(i % 200),
        dst: ip((i + 1 + Math.floor(i / 200)) % 200),
        first_session_id: i,
      })),
      truncated: false,
    })
    await openLateral()

    const svg = await graph()

    expect(svg.querySelectorAll('[data-node]').length).toBeLessThanOrEqual(24)
    expect(svg.querySelectorAll('[data-edge]').length).toBeLessThanOrEqual(40)
    expect(screen.getByText(/demasiado denso/i)).toBeInTheDocument()
    expect(within(await table()).getAllByRole('row')).toHaveLength(26)
  })

  it('con truncated avisa que pueden faltar conexiones, sin darlo por seguro', async () => {
    respond('/api/lateral', { ...lateral, truncated: true })
    await openLateral()

    expect(await screen.findByText(/Datos recortados/)).toHaveTextContent(
      /pueden faltar conexiones/i
    )
  })

  it('con datos recortados y grafo denso no promete que la tabla tiene todo', async () => {
    respond('/api/lateral', {
      nodes: [],
      edges: Array.from({ length: 30 }, (_, i) => ({
        ...lateral.edges[0],
        dst: `10.0.1.${i}`,
        first_session_id: i,
      })),
      truncated: true,
    })
    await openLateral()

    const note = await screen.findByText(/demasiado denso/i)

    expect(note).toHaveTextContent('La tabla lista las 30.')
    expect(note).not.toHaveTextContent(/tiene todas/i)
  })

  it('sin conexiones lo dice sin afirmar que no hubo movimiento', async () => {
    respond('/api/lateral', { nodes: [], edges: [], truncated: false })
    await openLateral()

    expect(
      await screen.findByText(/no se observaron conexiones/i)
    ).toHaveTextContent(/no demuestra que no las haya habido/i)
    expect(screen.queryByRole('group', { name: /^Grafo/ })).toBeNull()
  })

  it('si la API falla ofrece reintentar', async () => {
    fail('/api/lateral')
    await openLateral()

    expect(
      await screen.findByRole('button', { name: 'Reintentar' })
    ).toBeInTheDocument()
  })
})
