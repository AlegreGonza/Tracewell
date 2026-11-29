import { fixtures } from '@/test/fixtures'
import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { type Analytics } from '@/lib/api/schemas'

const PATH = '/capturas/analisis'
const base = fixtures.analytics as Analytics

function respond(patch: Partial<Analytics>) {
  server.use(
    http.get('/api/analytics', () => HttpResponse.json({ ...base, ...patch }))
  )
}

/** La tarjeta (region) de un gráfico, por su título. */
const chart = (name: string) => screen.findByRole('region', { name })

const TITLES = [
  'Enviado y recibido por destino externo',
  'Puertos y servicios',
  'Cuándo hubo sesiones de cada equipo local',
  'Duración de las sesiones',
  'Tamaño de las sesiones',
  'Dominios DNS más consultados',
  'Alertas en el tiempo',
]

describe('Análisis de datos', () => {
  it('sin captura invita a abrir una', async () => {
    await renderRoute(PATH)

    expect(await screen.findByTestId('empty-capture')).toBeInTheDocument()
  })

  it.each(TITLES)(
    '«%s» explica qué mirar, qué no prueba y trae tabla plegada',
    async (title) => {
      await renderRoute(PATH, { capture: true })

      const card = await chart(title)

      expect(within(card).getByText('Qué mirar:')).toBeInTheDocument()
      expect(within(card).getByText('Qué no prueba:')).toBeInTheDocument()
      expect(
        within(card).getByText('Ver los datos en tabla').closest('details')
      ).not.toHaveAttribute('open')
      expect(within(card).getByRole('table', { hidden: true })).toBeTruthy()
    }
  )

  it('está en el menú lateral', async () => {
    await renderRoute(PATH, { capture: true })

    expect(
      await screen.findByRole('link', { name: 'Análisis de datos' })
    ).toHaveAttribute('href', PATH)
  })

  it('muestra enviado y recibido en texto, también cuando uno es 0', async () => {
    await renderRoute(PATH, { capture: true })

    const card = await chart(TITLES[0])

    expect(within(card).getByText('Enviado: 0 B')).toBeInTheDocument()
    expect(within(card).getByText('Recibido: 800 B')).toBeInTheDocument()
  })

  it('un destino abre Sesiones filtrado por su IP usando el teclado', async () => {
    const user = userEvent.setup()
    const { router } = await renderRoute(PATH, { capture: true })
    const card = await chart(TITLES[0])

    within(card)
      .getByRole('link', { name: 'Ver sesiones de 203.0.113.9' })
      .focus()
    await user.keyboard('{Enter}')

    await screen.findByRole('heading', { level: 1, name: 'Sesiones' })
    expect(router.state.location.search).toMatchObject({ ip: '203.0.113.9' })
  })

  it('un puerto enlaza a Sesiones con protocolo y puerto', async () => {
    await renderRoute(PATH, { capture: true })

    const card = await chart(TITLES[1])

    const href = within(card)
      .getByRole('link', { name: 'Ver sesiones de TCP 443' })
      .getAttribute('href')
    expect(href).toContain('/capturas/sesiones')
    expect(href).toContain('protocol=TCP')
    expect(href).toContain('port=443')
  })

  it('un equipo del mapa de calor enlaza a sus sesiones y se resume en texto', async () => {
    await renderRoute(PATH, { capture: true })

    const card = await chart(TITLES[2])

    expect(
      within(card).getByRole('link', { name: 'Ver sesiones de 192.168.1.20' })
    ).toHaveAttribute('href', expect.stringContaining('ip=192.168.1.20'))
    expect(
      within(card).getByRole('img', { name: /192\.168\.1\.20: 94 sesiones/ })
    ).toBeInTheDocument()
  })

  it('las alertas se separan por severidad con nombre y total en texto', async () => {
    await renderRoute(PATH, { capture: true })

    const card = await chart(TITLES[6])

    expect(
      within(card).getByRole('img', { name: /^Alta: 3 alertas/ })
    ).toBeInTheDocument()
    expect(
      within(card).getByRole('link', { name: 'Ver alertas de severidad Alta' })
    ).toHaveAttribute('href', expect.stringContaining('severity=high'))
    expect(within(card).queryByRole('img', { name: /^Media/ })).toBeNull()
  })

  // 1700000000 = 22:13:20 UTC; tramos de 60 s.
  const binLink = (card: HTMLElement, name: RegExp) =>
    within(card).getByRole('link', { name })
  const searchOf = (link: HTMLElement) =>
    Object.fromEntries(
      new URL(link.getAttribute('href')!, 'http://x').searchParams
    )

  it('un tramo del mapa de calor enlaza a Sesiones por IP y tiempo', async () => {
    await renderRoute(PATH, { capture: true })
    const card = await chart(TITLES[2])

    const link = binLink(card, /192\.168\.1\.20, tramo desde las 22:13:20/)

    expect(searchOf(link)).toMatchObject({
      ip: '192.168.1.20',
      from: '1700000000',
      to: '1700000060',
    })
  })

  it.each([
    [2, /192\.168\.1\.20, tramo desde las 22:15:20/],
    [6, /Alta, tramo desde las 22:15:20/],
  ])('el último tramo del gráfico %i manda solo from', async (i, name) => {
    await renderRoute(PATH, { capture: true })
    const card = await chart(TITLES[i])

    const search = searchOf(binLink(card, name))

    expect(search.from).toBe('1700000120')
    expect(search).not.toHaveProperty('to')
  })

  it.each([2, 6])(
    'un tramo vacío del gráfico %i no es un enlace',
    async (i) => {
      await renderRoute(PATH, { capture: true })
      const card = await chart(TITLES[i])

      expect(
        within(card).queryByRole('link', { name: /tramo desde las 22:14:20/ })
      ).toBeNull()
    }
  )

  it('cada fila es una sola parada de Tab y las flechas recorren sus tramos', async () => {
    const user = userEvent.setup()
    const { router } = await renderRoute(PATH, { capture: true })
    const card = await chart(TITLES[2])
    const first = binLink(card, /tramo desde las 22:13:20/)
    const last = binLink(card, /tramo desde las 22:15:20/)
    expect([first.tabIndex, last.tabIndex]).toEqual([0, -1])

    first.focus()
    await user.keyboard('{ArrowRight}')
    expect(last).toHaveFocus()
    expect([first.tabIndex, last.tabIndex]).toEqual([-1, 0])
    await user.keyboard('{Home}')
    expect(first).toHaveFocus()
    await user.keyboard('{Enter}')

    await screen.findByRole('heading', { level: 1, name: 'Sesiones' })
    expect(router.state.location.search).toMatchObject({
      ip: '192.168.1.20',
      from: 1700000000,
      to: 1700000060,
    })
  })

  it('el clic en un tramo de alertas abre Sesiones sin filtro de IP', async () => {
    const user = userEvent.setup()
    const { router } = await renderRoute(PATH, { capture: true })
    const card = await chart(TITLES[6])

    await user.click(binLink(card, /Alta, tramo desde las 22:13:20/))

    await screen.findByRole('heading', { level: 1, name: 'Sesiones' })
    expect(router.state.location.search).toEqual({
      from: 1700000000,
      to: 1700000060,
      page: 1,
      size: 50,
    })
  })

  it.each([
    [2, /pueden aparecer más/],
    [6, /no solo las de las alertas/],
  ])('el gráfico %i avisa qué trae el filtro por tramo', async (i, text) => {
    await renderRoute(PATH, { capture: true })

    expect(await chart(TITLES[i])).toHaveTextContent(text)
  })

  it.each([2, 6])(
    'la tabla del gráfico %i ofrece el mismo enlace por tramo',
    async (i) => {
      await renderRoute(PATH, { capture: true })
      const card = await chart(TITLES[i])

      const table = within(card).getByRole('table', { hidden: true })

      const links = within(table).getAllByRole('link', { hidden: true })
      expect(links[0]).toHaveAttribute(
        'href',
        expect.stringContaining('from=1700000000')
      )
    }
  )

  it('un nombre DNS hostil y largo se muestra como texto', async () => {
    const name = `<img src=x onerror=alert(1)>${'a'.repeat(200)}.test`
    respond({ dns_domains: [{ name, queries: 3 }] })
    await renderRoute(PATH, { capture: true })

    const card = await chart(TITLES[5])

    expect(within(card).getAllByText(name).length).toBeGreaterThan(0)
    expect(card.querySelector('img')).toBeNull()
  })

  it('cada gráfico sin datos tiene su propio estado vacío', async () => {
    respond({
      destinations: [],
      ports: [],
      heatmap: { start: null, bin_seconds: 0, bins: 0, hosts: [] },
      durations: [{ label: 'menos de 1 s', count: 0 }],
      sizes: [],
      dns_domains: [],
      alerts: { start: null, bin_seconds: 0, items: [] },
    })
    await renderRoute(PATH, { capture: true })

    for (const title of TITLES) {
      const card = await chart(title)
      expect(within(card).getByTestId('chart-empty')).toBeInTheDocument()
      expect(within(card).queryByRole('table', { hidden: true })).toBeNull()
    }
  })

  it('sin sesiones avisa que no hay datos para analizar', async () => {
    respond({ sessions_total: 0 })
    await renderRoute(PATH, { capture: true })

    expect(
      await screen.findByText(/no tiene sesiones para analizar/)
    ).toBeInTheDocument()
  })

  it('con pocas sesiones advierte que no alcanza para sacar conclusiones', async () => {
    respond({ sessions_total: 3 })
    await renderRoute(PATH, { capture: true })

    expect(await screen.findByText(/Muy pocos datos/)).toBeInTheDocument()
  })

  it.each([
    [true, 1],
    [false, 0],
  ])(
    'con truncated=%s los avisos de datos recortados son %i',
    async (truncated, count) => {
      respond({ truncated })
      await renderRoute(PATH, { capture: true })
      await chart(TITLES[0])

      expect(screen.queryAllByText(/Datos recortados/)).toHaveLength(count)
    }
  )

  it('si la API falla ofrece reintentar', async () => {
    server.use(
      http.get('/api/analytics', () =>
        HttpResponse.json({ detail: 'falló' }, { status: 500 })
      )
    )
    await renderRoute(PATH, { capture: true })

    expect(
      await screen.findByRole('button', { name: 'Reintentar' })
    ).toBeInTheDocument()
  })
})
