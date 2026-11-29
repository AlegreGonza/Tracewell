import { fixtures } from '@/test/fixtures'
import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { fireEvent, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { type Network } from '@/lib/api/schemas'

const PATH = '/capturas/red'
const base = fixtures.network as Network

function respond(patch: Partial<Network>) {
  server.use(
    http.get('/api/network', () => HttpResponse.json({ ...base, ...patch }))
  )
}

const open = (vista?: string) =>
  renderRoute(vista ? `${PATH}?vista=${vista}` : PATH, { capture: true })

/** La tarjeta (region) de un gráfico, por su título. */
const chart = (name: string) => screen.findByRole('region', { name })

const MAP = 'Mapa vivo: quién habló con quién'
const SCATTER = 'Duración frente a datos'

const VIEWS: [string, string[]][] = [
  ['mapa', [MAP]],
  ['flujos', ['De qué equipo a qué destino', 'Qué equipo usa qué servicio']],
  ['tendencias', ['Tráfico por servicio en el tiempo', 'Salida y entrada']],
  ['patrones', [SCATTER]],
  ['rankings', ['Quién más habla', 'Datos por equipo y destino']],
  [
    'radiografia',
    [
      'Datos por servicio',
      'Cuánto salió y cuánto entró',
      'Cifrado según el puerto',
    ],
  ],
]

describe('Ver la red', () => {
  it('test_pantalla_sin_captura_invita_a_abrir_una', async () => {
    await renderRoute(PATH)

    expect(await screen.findByTestId('empty-capture')).toBeInTheDocument()
  })

  it('test_pantalla_con_captura_esta_en_el_menu_lateral', async () => {
    await open()

    expect(
      await screen.findByRole('link', { name: 'Ver la red' })
    ).toHaveAttribute('href', PATH)
  })

  it.each(VIEWS)(
    'test_vista_%s_cada_grafico_explica_y_trae_tabla',
    async (vista, titles) => {
      await open(vista)

      for (const title of titles) {
        const card = await chart(title)
        expect(within(card).getByText('Qué mirar:')).toBeInTheDocument()
        expect(within(card).getByText('Qué no prueba:')).toBeInTheDocument()
        expect(
          within(card).getByRole('table', { hidden: true })
        ).toBeInTheDocument()
      }
    }
  )

  it('test_pestanas_al_elegir_una_cambia_la_url', async () => {
    const user = userEvent.setup()
    const { router } = await open()

    await user.click(await screen.findByRole('link', { name: 'Flujos' }))

    expect(await chart(VIEWS[1][1][0])).toBeInTheDocument()
    expect(router.state.location.search).toMatchObject({ vista: 'flujos' })
  })

  it('test_vista_desconocida_en_la_url_muestra_el_mapa', async () => {
    await open('geo')

    expect(await chart(MAP)).toBeInTheDocument()
  })

  it('test_resto_de_flujos_se_avisa_con_sus_numeros', async () => {
    await open()

    expect(
      await screen.findByText(/quedan 3 flujos \(7 sesiones, 400 B\)/)
    ).toBeInTheDocument()
  })

  it('test_datos_recortados_y_escasos_se_avisan', async () => {
    respond({ truncated: true, sessions_total: 4 })
    await open()

    expect(await screen.findByText(/Datos recortados/)).toBeInTheDocument()
    expect(screen.getByText(/Muy pocos datos/)).toBeInTheDocument()
  })

  it('test_captura_sin_sesiones_no_se_presenta_como_todo_bien', async () => {
    respond({ sessions_total: 0, flows: [], points: [] })
    await open()

    expect(
      await screen.findByText(/no significa que esté todo bien/)
    ).toBeInTheDocument()
  })

  it('test_error_del_servidor_ofrece_reintentar', async () => {
    server.use(
      http.get('/api/network', () =>
        HttpResponse.json({ detail: 'boom' }, { status: 500 })
      )
    )
    await open()

    expect(
      await screen.findByRole('button', { name: 'Reintentar' })
    ).toBeInTheDocument()
  })

  it('test_mapa_no_inventa_un_router', async () => {
    await open()

    const card = await chart(MAP)

    expect(
      within(card).getByText(/no es un router detectado/)
    ).toBeInTheDocument()
  })

  it('test_mapa_al_elegir_un_equipo_con_teclado_lo_resume_en_texto', async () => {
    const user = userEvent.setup()
    await open()
    const card = await chart(MAP)

    within(card)
      .getByRole('button', {
        name: /^10\.0\.0\.23, equipo interno.*con alerta/,
      })
      .focus()
    await user.keyboard('{Enter}')

    expect(within(card).getByRole('status')).toHaveTextContent(
      /10\.0\.0\.23: 1 flujo .*Conexión a un puerto sospechoso/
    )
  })

  it('test_mapa_al_mover_el_deslizador_resume_solo_ese_tramo', async () => {
    await open()
    const card = await chart(MAP)

    fireEvent.change(
      within(card).getByRole('slider', { name: 'Tramo de la captura' }),
      { target: { value: '3' } }
    )

    expect(within(card).getByRole('status')).toHaveTextContent(/: 1 flujo /)
    fireEvent.click(within(card).getByRole('button', { name: 'Ver todo' }))
    expect(within(card).getByRole('status')).toHaveTextContent(/: 3 flujos /)
  })

  it('test_mapa_al_reproducir_ofrece_pausar', async () => {
    const user = userEvent.setup()
    await open()
    const card = await chart(MAP)

    await user.click(within(card).getByRole('button', { name: 'Reproducir' }))

    expect(
      within(card).getByRole('button', { name: 'Pausar' })
    ).toBeInTheDocument()
  })

  it('test_tendencias_al_mover_el_deslizador_lee_el_tramo', async () => {
    await open('tendencias')
    const card = await chart(VIEWS[2][1][0])

    fireEvent.change(within(card).getByRole('slider'), {
      target: { value: '2' },
    })

    expect(within(card).getByRole('status')).toHaveTextContent(
      /22:13:40.*TCP 4444: 3\.13 KB/
    )
  })

  it('test_tendencias_aclara_que_reparte_los_bytes_en_la_duracion', async () => {
    await open('tendencias')

    const card = await chart(VIEWS[2][1][0])

    expect(within(card).getByText(/reparten.*por igual/)).toBeInTheDocument()
  })

  it('test_tendencias_con_un_solo_tramo_dice_datos_insuficientes', async () => {
    respond({
      series: {
        ...base.series,
        bytes: [[1], [1], [1]],
        outbound: [1],
        inbound: [1],
      },
    })
    await open('tendencias')

    const card = await chart(VIEWS[2][1][0])

    expect(within(card).getByTestId('chart-empty')).toHaveTextContent(
      'Datos insuficientes'
    )
  })

  it('test_tendencias_sin_trafico_externo_lo_explica_sin_dibujar_ceros', async () => {
    const zeros = base.series.outbound.map(() => 0)
    respond({ series: { ...base.series, outbound: zeros, inbound: zeros } })
    await open('tendencias')

    const card = await chart(VIEWS[2][1][1])

    expect(within(card).getByTestId('chart-empty')).toHaveTextContent(
      /no prueba que no haya salido nada/i
    )
  })

  it('test_dispersion_cada_punto_abre_su_sesion', async () => {
    await open('patrones')
    const card = await chart(SCATTER)

    expect(
      within(card).getByRole('link', { name: /^Sesión 2,.*con alerta/ })
    ).toHaveAttribute('href', expect.stringContaining('sesion=2'))
  })

  it('test_dispersion_con_todas_las_sesiones_dibujadas_no_dice_que_faltan', async () => {
    const points = Array.from({ length: 101 }, (_, i) => ({
      ...base.points[0],
      session_id: i + 1,
    }))
    respond({ points, sessions_total: 101 })
    await open('patrones')

    const card = await chart(SCATTER)

    expect(within(card).getByText(/La tabla lista 100/)).toBeInTheDocument()
    expect(card).not.toHaveTextContent('no es la captura completa')
  })

  it('test_dispersion_con_duraciones_de_milisegundos_no_estira_el_eje_a_un_segundo', async () => {
    respond({
      points: base.points.map((p) => ({ ...p, duration: 0.2 })),
    })
    await open('patrones')

    const drawing = within(await chart(SCATTER)).getByRole('group', {
      name: /^Dispersión/,
    })

    expect(within(drawing).getByText('200 ms')).toBeInTheDocument()
    expect(within(drawing).queryByText('1.00 s')).not.toBeInTheDocument()
  })

  it('test_patrones_suma_el_mapa_de_calor', async () => {
    await open('patrones')

    expect(
      await chart('Cuándo hubo sesiones de cada equipo local')
    ).toBeInTheDocument()
  })

  it('test_radiografia_dice_que_el_cifrado_es_estimado_por_puerto', async () => {
    await open('radiografia')

    const card = await chart('Cifrado según el puerto')

    expect(within(card).getByText(/estimación/)).toBeInTheDocument()
  })

  it.each(VIEWS.map(([vista, titles]) => [vista, titles[0]]))(
    'test_vista_%s_con_nombres_hostiles_los_muestra_como_texto',
    async (vista, title) => {
      const evil = '<img src=x onerror=alert(1)>'
      respond({
        flows: base.flows.map((f) => ({ ...f, client: evil, service: evil })),
        series: { ...base.series, services: [evil, 'b', 'c'] },
        points: base.points.map((p) => ({
          ...p,
          client: evil,
          service: evil,
        })),
      })
      await open(vista)

      const card = await chart(title)

      expect(card.innerHTML).toContain('&lt;img')
      expect(document.querySelector('img[src="x"]')).toBeNull()
    }
  )
})
