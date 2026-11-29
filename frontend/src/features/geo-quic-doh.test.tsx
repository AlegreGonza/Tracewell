import { fixtures } from '@/test/fixtures'
import { apiError } from '@/test/handlers'
import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse, type JsonBodyType } from 'msw'
import { describe, expect, it } from 'vitest'

const WAIT = { timeout: 3000 }
const HOSTIL = '<img src=x onerror=alert(1)>'
const GEO = { asn: 15133, country: 'US', org: HOSTIL }
const ATTRIBUTION = {
  text: 'IP Geolocation by DB-IP',
  url: 'https://db-ip.com',
}
const SUPERSEDED =
  'resultado descartado: mientras se analizaba, otra carga o un cierre posterior lo reemplazó'

const OFF = {
  loaded: false,
  source: null,
  ranges: 0,
  fields: [],
  attribution: null,
}
const loaded = (attribution: typeof ATTRIBUTION | null = ATTRIBUTION) => ({
  loaded: true,
  source: 'pais.csv',
  ranges: 1234,
  fields: ['asn', 'country', 'org'],
  attribution,
})

const get = (path: string, body: JsonBodyType) =>
  server.use(http.get(path, () => HttpResponse.json(body)))

async function openSession(extra: Record<string, unknown>) {
  const item = { ...fixtures.sessions.items[0], ...extra }
  get('/api/sessions', { total: 1, items: [item] })
  await renderRoute('/capturas/sesiones?sesion=0&page=1&size=50', {
    capture: true,
  })
  const dialog = within(await screen.findByRole('dialog', {}, WAIT))
  await dialog.findByText('Paquetes', {}, WAIT)
  return dialog
}

const attributionLinks = () =>
  screen.queryAllByRole('link', { name: ATTRIBUTION.text, hidden: true })

async function typeDatabasePath(path: string) {
  const user = userEvent.setup()
  await renderRoute('/capturas/indicadores')
  await user.type(
    await screen.findByLabelText(/Ruta de la base de ASN y país/),
    path
  )
  await user.click(screen.getByRole('button', { name: 'Cargar base' }))
  return user
}

describe('base de ASN y país', () => {
  it('test_base_ip_al_cargar_un_archivo_muestra_el_estado_y_la_atribucion', async () => {
    let state: JsonBodyType = OFF
    const sent: unknown[] = []
    server.use(
      http.get('/api/ip-database', () => HttpResponse.json(state)),
      http.post('/api/ip-database', async ({ request }) => {
        sent.push(await request.json())
        state = loaded()
        return HttpResponse.json(state)
      })
    )

    await typeDatabasePath('D:/pais.csv')

    expect(await screen.findByText('pais.csv')).toBeInTheDocument()
    expect(screen.getByText(/1\.234 rangos/)).toBeInTheDocument()
    expect(attributionLinks()[0]).toHaveAttribute('href', ATTRIBUTION.url)
    expect(sent).toEqual([{ path: 'D:/pais.csv' }])
  })

  it.each([
    [409, 'hay una base de IP cargándose: esperá a que termine'],
    [422, 'línea 1: rango invertido'],
  ])('test_base_ip_con_error_%s_muestra_el_detalle', async (status, detail) => {
    server.use(http.post('/api/ip-database', () => apiError(status, detail)))

    await typeDatabasePath('D:/mala.csv')

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(detail)
  })

  it('test_base_ip_quitar_pide_confirmacion_y_borra', async () => {
    let state: JsonBodyType = loaded(null)
    server.use(
      http.get('/api/ip-database', () => HttpResponse.json(state)),
      http.delete('/api/ip-database', () => {
        state = OFF
        return HttpResponse.json(state)
      })
    )
    const user = userEvent.setup()
    await renderRoute('/capturas/indicadores')

    await user.click(await screen.findByRole('button', { name: 'Quitar base' }))
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Quitar base',
      })
    )

    expect(await screen.findByText('Sin base cargada')).toBeInTheDocument()
  })

  it('test_equipos_con_geo_lo_muestra_como_texto_con_atribucion', async () => {
    get('/api/ip-database', loaded())
    const [first, ...rest] = fixtures.hosts.items
    get('/api/hosts', {
      ...fixtures.hosts,
      items: [{ ...first, geo: GEO }, ...rest],
    })

    await renderRoute('/capturas/equipos', { capture: true })

    expect(
      await screen.findByText(`País US · AS15133 · ${HOSTIL}`, {}, WAIT)
    ).toBeInTheDocument()
    await waitFor(() => expect(attributionLinks()).toHaveLength(1), WAIT)
    expect(document.querySelector('img[src="x"]')).toBeNull()
  })

  it('test_equipos_sin_geo_no_muestra_columna_ni_atribucion', async () => {
    get('/api/ip-database', loaded())

    await renderRoute('/capturas/equipos', { capture: true })
    await screen.findByRole('table', {}, WAIT)

    expect(screen.queryByText('País y red (ASN)')).not.toBeInTheDocument()
    expect(attributionLinks()).toHaveLength(0)
  })

  it('test_destinos_con_geo_parcial_muestra_solo_lo_que_hay', async () => {
    get('/api/ip-database', loaded())
    const [first, ...rest] = fixtures.analytics.destinations
    get('/api/analytics', {
      ...fixtures.analytics,
      destinations: [
        { ...first, geo: { asn: null, country: 'US', org: null } },
        ...rest,
      ],
    })

    await renderRoute('/capturas/analisis', { capture: true })

    expect(
      await screen.findAllByText('País US', { exact: false }, WAIT)
    ).not.toHaveLength(0)
    expect(screen.queryByText(/null/)).toBeNull()
    await waitFor(() => expect(attributionLinks()).toHaveLength(1), WAIT)
  })

  it('test_sesion_con_geo_muestra_origen_y_destino_con_atribucion', async () => {
    get('/api/ip-database', loaded())

    const dialog = await openSession({
      dst_geo: GEO,
      src_geo: { asn: 64500, country: null, org: null },
    })

    expect(
      dialog.getByText(`País US · AS15133 · ${HOSTIL}`)
    ).toBeInTheDocument()
    expect(dialog.getByText('AS64500')).toBeInTheDocument()
    expect(
      await dialog.findByRole('link', { name: ATTRIBUTION.text })
    ).toBeInTheDocument()
  })

  it('test_sesion_con_geo_sin_atribucion_no_muestra_enlace', async () => {
    get('/api/ip-database', loaded(null))

    const dialog = await openSession({ dst_geo: GEO })

    expect(
      dialog.getByText(`País US · AS15133 · ${HOSTIL}`)
    ).toBeInTheDocument()
    expect(attributionLinks()).toHaveLength(0)
  })
})

describe('QUIC', () => {
  it('test_quic_descifrado_muestra_version_sni_alpn_y_ja4_como_texto', async () => {
    const dialog = await openSession({
      quic: {
        version: '2',
        status: 'ok',
        sni: HOSTIL,
        alpn: 'h3',
        ja4: 'q13d0310h3_aaaa_bbbb',
      },
    })

    const quic = within(dialog.getByRole('region', { name: /QUIC/ }))
    expect(quic.getByText('QUIC versión 2')).toBeInTheDocument()
    expect(quic.getByText(HOSTIL)).toBeInTheDocument()
    expect(quic.getByText('h3')).toBeInTheDocument()
    expect(quic.getByText('q13d0310h3_aaaa_bbbb')).toBeInTheDocument()
    expect(quic.getByText(/Qué no prueba/)).toBeInTheDocument()
  })

  it('test_quic_sin_criptografia_avisa_y_no_inventa_el_nombre', async () => {
    const dialog = await openSession({
      quic: {
        version: '1',
        status: 'sin_criptografia',
        sni: null,
        alpn: null,
        ja4: null,
      },
    })

    const quic = within(dialog.getByRole('region', { name: /QUIC/ }))
    expect(quic.getByText(/no se pudo abrir el saludo/i)).toBeInTheDocument()
    expect(quic.queryByText('Sitio pedido (SNI)')).not.toBeInTheDocument()
  })
})

describe('DoH', () => {
  it('test_doh_posible_en_sesion_se_presenta_sin_certeza', async () => {
    const dialog = await openSession({
      doh: { level: 'posible', reason: HOSTIL },
    })

    expect(
      dialog.getByText('Posible DNS sobre HTTPS (sin confirmar)')
    ).toBeInTheDocument()
    expect(dialog.getByText(HOSTIL)).toBeInTheDocument()
    expect(dialog.queryByText(/DNS sobre HTTPS observado/)).toBeNull()
  })

  it.each([
    ['observado', 'DNS sobre HTTPS observado'],
    ['posible', 'Posible DNS sobre HTTPS (sin confirmar)'],
  ])('test_doh_%s_en_peticion_http_lleva_su_etiqueta', async (level, label) => {
    const [first] = fixtures.http.items
    get('/api/http', {
      ...fixtures.http,
      items: [{ ...first, doh: { level, reason: 'motivo de prueba' } }],
    })
    const user = userEvent.setup()
    await renderRoute('/capturas/trafico', { capture: true })

    await user.click(await screen.findByRole('tab', { name: /HTTP/ }))

    expect(await screen.findByText(label, {}, WAIT)).toBeInTheDocument()
    expect(screen.getByText('motivo de prueba')).toBeInTheDocument()
  })
})

describe('carga atrasada o reemplazada (409)', () => {
  const current = { ...fixtures.capture, source: 'actual.pcap' }
  const serveCurrent = () => get('/api/capture', current)

  it('test_demo_descartada_avisa_sin_error_y_muestra_el_analisis_actual', async () => {
    server.use(http.post('/api/demo', () => apiError(409, SUPERSEDED)))
    const user = userEvent.setup()
    await renderRoute('/')
    serveCurrent()

    await user.click(await screen.findByRole('button', { name: /Modo demo/ }))

    const [notice] = await screen.findAllByText(SUPERSEDED, {}, WAIT)
    expect(notice.closest('[data-sonner-toast]')).toHaveAttribute(
      'data-type',
      'info'
    )
    expect(await screen.findByText('actual.pcap')).toBeInTheDocument()
  })

  it('test_trabajo_reemplazado_avisa_y_refresca_sin_decir_que_nada_cambio', async () => {
    server.use(
      http.get('/api/analyze/jobs/job-1', () =>
        HttpResponse.json({
          ...fixtures.analyzeJob,
          state: 'cancelled',
          summary: null,
        })
      )
    )
    serveCurrent()
    const user = userEvent.setup()
    await renderRoute('/', { capture: true })
    await user.type(
      await screen.findByLabelText(/Ruta del archivo/),
      'viejo.pcap'
    )

    await user.click(screen.getByRole('button', { name: 'Analizar' }))

    const panel = await screen.findByRole('region', {
      name: 'Análisis de archivo',
    })
    await waitFor(
      () => expect(panel).toHaveTextContent(/otra carga o un cierre/),
      WAIT
    )
    expect(await screen.findByText('actual.pcap')).toBeInTheDocument()
    expect(screen.queryByText(/ya estaba cargado no cambió/)).toBeNull()
  })

  it('test_detener_en_vivo_descartado_no_reintenta_solo', async () => {
    let stops = 0
    server.use(
      http.get('/api/live/status', () =>
        HttpResponse.json({ ...fixtures.liveStatus, state: 'finished' })
      ),
      http.post('/api/live/stop', () => {
        stops += 1
        return apiError(409, SUPERSEDED)
      })
    )
    serveCurrent()

    await renderRoute('/', { capture: true })
    await screen.findByText('actual.pcap', {}, WAIT)
    await new Promise((r) => setTimeout(r, 500))

    expect(stops).toBe(1)
  })
})
