// Comportamientos de la maqueta aprobada, repartidos entre varias pantallas.
import { fixtures } from '@/test/fixtures'
import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { fireEvent, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import { type Alert, type Triage } from '@/lib/api/schemas'
import { iconFor } from '@/components/node-icon-data'
import { deriveIndicators } from '@/features/indicadores/derived'
import { particles } from '@/features/red/particles'
import { conversationFilter } from '@/features/triaje/guide'

const triage = fixtures.triage as Triage

const respond = (path: string, body: object) =>
  server.use(http.get(path, () => HttpResponse.json(body)))

async function openMap() {
  await renderRoute('/capturas/red', { capture: true })
  return screen.findByRole('region', { name: /^Mapa vivo/ })
}

const kpi = (card: HTMLElement, name: string) =>
  within(card).getByRole('group', { name })

describe('navegación agrupada', () => {
  it('test_pestanas_se_agrupan_en_investigar_y_ver_la_red', async () => {
    await renderRoute('/capturas/triaje', { capture: true })

    const investigate = await screen.findByRole('navigation', {
      name: 'Investigar',
    })
    const view = screen.getByRole('navigation', { name: 'Ver la red' })

    expect(
      within(investigate).getByRole('link', { name: 'Qué reviso primero' })
    ).toHaveAttribute('aria-current', 'page')
    expect(within(investigate).getAllByRole('link')).toHaveLength(7)
    expect(within(view).getAllByRole('link')).toHaveLength(6)
  })
})

describe('mapa vivo', () => {
  it('test_cifras_sin_seleccion_suman_los_flujos_detallados', async () => {
    const card = await openMap()

    expect(kpi(card, 'Conexiones')).toHaveTextContent('11')
    expect(kpi(card, 'Flujos con alerta')).toHaveTextContent('1')
  })

  it('test_cifras_al_elegir_un_equipo_siguen_la_seleccion', async () => {
    const card = await openMap()

    fireEvent.click(
      within(card).getByRole('button', { name: /^10\.0\.0\.23, equipo/ })
    )

    expect(kpi(card, 'Conexiones')).toHaveTextContent('1')
    expect(kpi(card, 'Salió de la red')).toHaveTextContent('2.93 KB')
    expect(kpi(card, 'Entró a la red')).toHaveTextContent('200 B')
  })

  it('test_cifras_al_mover_el_tiempo_siguen_el_tramo', async () => {
    const card = await openMap()

    fireEvent.change(within(card).getByRole('slider'), {
      target: { value: '3' },
    })

    expect(kpi(card, 'Conexiones')).toHaveTextContent('4')
  })

  it('test_luces_distinguen_envio_y_respuesta_con_forma', async () => {
    const card = await openMap()

    const sent = card.querySelector('[data-particle="envio"] circle')!
    const back = card.querySelector('[data-particle="respuesta"] rect')

    expect(sent).not.toBeNull()
    expect(back).not.toBeNull()
  })

  it('test_luces_con_movimiento_reducido_no_se_dibujan', async () => {
    const original = window.matchMedia
    vi.spyOn(window, 'matchMedia').mockImplementation((query) => ({
      ...original(query),
      matches: query.includes('reduce'),
    }))

    const card = await openMap()

    expect(card.querySelector('[data-particle]')).toBeNull()
    expect(
      within(card).queryByRole('button', { name: 'Frenar las luces' })
    ).toBeNull()
  })

  it('test_luces_se_pueden_frenar', async () => {
    const user = userEvent.setup()
    const card = await openMap()
    const pause = vi.fn()
    const svg = card.querySelector<SVGSVGElement>('svg[data-map]')!
    Object.assign(svg, { pauseAnimations: pause, unpauseAnimations: vi.fn() })

    await user.click(
      within(card).getByRole('button', { name: 'Frenar las luces' })
    )

    expect(pause).toHaveBeenCalled()
  })

  it('test_luces_con_muchas_lineas_respetan_el_tope', () => {
    const edges = Array.from({ length: 200 }, (_, i) => ({
      key: String(i),
      sent: 1000,
      received: 1000,
    }))

    expect(particles(edges).length).toBeLessThanOrEqual(80)
  })

  it('test_luces_sin_respuesta_no_inventan_una', () => {
    const dots = particles([{ key: 'a', sent: 10, received: 0 }])

    expect(dots.length).toBeGreaterThan(0)
    expect(dots.some((d) => d.reply)).toBe(false)
  })

  it.each([
    [[], 'equipo'],
    [['HTTPS', 'HTTP'], 'web'],
    [['DNS'], 'dns'],
    [['SSH'], 'consola'],
    [['TCP/4444'], 'desconocido'],
    [['HTTPS', 'SSH'], 'servidor'],
  ])('test_icono_con_servicios_%j_es_%s', (services, icon) => {
    expect(iconFor(services)).toBe(icon)
  })

  it('test_equipo_que_solo_inicia_lleva_icono_generico', async () => {
    const card = await openMap()

    const node = within(card).getByRole('button', {
      name: /^10\.0\.0\.23, equipo/,
    })

    expect(node.querySelector('[data-icon]')).toHaveAttribute(
      'data-icon',
      'equipo'
    )
  })
})

const detail = () =>
  screen.findByRole('region', { name: 'Detalle de la conversación' })

describe('triaje: detalle de la conversación', () => {
  it('test_detalle_explica_por_que_que_hacer_y_que_no_prueba', async () => {
    await renderRoute('/capturas/triaje', { capture: true })

    const panel = await detail()

    expect(panel).toHaveTextContent('Por qué está en este lugar')
    expect(panel).toHaveTextContent('Qué hacer ahora')
    expect(panel).toHaveTextContent('Qué no prueba')
    expect(within(panel).getAllByRole('checkbox').length).toBeGreaterThan(0)
    expect(
      within(panel).getByRole('button', { name: 'Copiar filtro de Wireshark' })
    ).toBeInTheDocument()
  })

  it('test_detalle_al_elegir_otra_fila_cambia', async () => {
    const user = userEvent.setup()
    await renderRoute('/capturas/triaje', { capture: true })
    await detail()

    await user.click(
      screen.getByRole('button', { name: /^2\. 192\.168\.1\.10/ })
    )

    expect(await detail()).toHaveTextContent('Alerta baja: Dos')
  })

  it('test_lista_larga_se_pagina_de_a_diez', async () => {
    const [first] = triage.items
    respond('/api/triage', {
      ...triage,
      items: Array.from({ length: 25 }, (_, i) => ({
        ...first,
        session_id: 100 + i,
      })),
      scored: 25,
    })
    const user = userEvent.setup()
    await renderRoute('/capturas/triaje', { capture: true })
    const list = await screen.findByRole('list', {
      name: 'Conversaciones ordenadas por puntaje',
    })
    expect(within(list).getAllByRole('listitem')).toHaveLength(10)

    await user.click(screen.getByRole('button', { name: 'Página siguiente' }))

    expect(
      within(list).getByRole('listitem', { name: 'Sesión 110' })
    ).toBeInTheDocument()
  })

  it('test_filtro_con_datos_validos_usa_extremos_y_puerto', () => {
    expect(conversationFilter(triage.items[0])).toBe(
      'ip.addr==192.168.1.66 && ip.addr==203.0.113.9 && tcp.port==50000 && tcp.port==443'
    )
  })

  it('test_filtro_con_ip_hostil_no_se_arma', () => {
    const hostile = { ...triage.items[0], dst_ip: '1.1.1.1 || frame' }

    expect(conversationFilter(hostile)).toBeNull()
  })
})

describe('alertas: beaconing e historia como vistas', () => {
  it('test_vista_historia_cuenta_la_alerta_a_pantalla_completa', async () => {
    await renderRoute('/capturas/alertas?vista=historia', { capture: true })

    expect(
      await screen.findByRole('region', { name: 'Historia de la alerta' })
    ).toBeInTheDocument()
    expect(screen.getByLabelText('Alerta')).toBeInTheDocument()
  })

  it('test_vista_beaconing_sin_alertas_de_ritmo_no_lo_presenta_como_limpio', async () => {
    await renderRoute('/capturas/alertas?vista=beaconing', { capture: true })

    expect(
      await screen.findByText(/no significa que no haya conexiones periódicas/i)
    ).toBeInTheDocument()
  })
})

describe('indicadores: dónde se vio', () => {
  it('test_indicador_dice_entre_que_equipos_y_puerto_se_vio', () => {
    const alert = {
      name: 'Puerto raro',
      src_ip: '10.0.0.23',
      dst_ip: '192.0.2.66',
      evidence: { port: 4444 },
    } as unknown as Alert

    const [first] = deriveIndicators([alert]).items

    expect(first.where).toEqual(['10.0.0.23 → 192.0.2.66, puerto 4444'])
  })
})
