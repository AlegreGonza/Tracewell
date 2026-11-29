import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'

const event = (i: number, patch: Record<string, unknown> = {}) => ({
  ts: 1700000000 + i,
  kind: 'alerta',
  title: `Hecho ${i}`,
  detail: `detalle ${i}`,
  ips: ['10.0.0.5'],
  ...patch,
})

const abrir = async (items: object[], total = items.length) => {
  server.use(
    http.get('/api/case-timeline', () =>
      HttpResponse.json({
        host: null,
        total,
        truncated: total > items.length,
        items,
      })
    )
  )
  await renderRoute('/capturas/cronologia', { capture: true })
  return screen.findByRole('group', { name: /Cronología por carriles/ })
}

const marks = (chart: HTMLElement) => within(chart).getAllByRole('button')

describe('Cronología gráfica', () => {
  it('test_carriles_dicen_cuantos_hechos_hay_incluso_cero', async () => {
    const chart = await abrir([event(0), event(1, { kind: 'dns' })])

    expect(chart).toHaveTextContent('Alertas (1)')
    expect(chart).toHaveTextContent('DNS (1)')
    expect(chart).toHaveTextContent('IOC (0)')
  })

  it('test_carriles_con_tipo_desconocido_no_pierde_el_hecho', async () => {
    const chart = await abrir([event(0, { kind: 'nuevo' })])

    expect(chart).toHaveTextContent('Otros (1)')
    expect(marks(chart)).toHaveLength(1)
  })

  it('test_teclado_recorre_en_orden_con_una_sola_parada_de_tab', async () => {
    const user = userEvent.setup()
    const chart = await abrir([event(0), event(1, { kind: 'dns' })])
    const [first] = marks(chart)

    expect(
      marks(chart).filter((m) => m.getAttribute('tabindex') === '0')
    ).toEqual([first])
    first.focus()
    await user.keyboard('{ArrowRight}')

    expect(document.activeElement).toHaveAccessibleName(/Hecho 1/)
    expect(
      screen.getByRole('region', { name: 'Hecho elegido' })
    ).toHaveTextContent('detalle 1')
  })

  it('test_clic_muestra_el_detalle_como_texto', async () => {
    const detail = '<img src=x onerror=alert(1)>'
    const chart = await abrir([event(0), event(1, { detail })])

    await userEvent.click(
      within(chart).getByRole('button', { name: /Hecho 1/ })
    )

    const panel = screen.getByRole('region', { name: 'Hecho elegido' })
    expect(panel).toHaveTextContent(detail)
    expect(panel.querySelector('img')).toBeNull()
  })

  it('test_grafico_con_datos_recortados_dice_cuantos_faltan', async () => {
    await abrir([event(0)], 900)

    expect(screen.getByText(/quedan 899 fuera/)).toBeVisible()
  })

  it.each([
    [
      'alerta',
      { kind: 'alerta', id: 7 },
      'Ver la alerta',
      '/capturas/alertas?alerta=7',
    ],
    [
      'sesion',
      { kind: 'sesion', session_id: 0 },
      'Ver la sesión 0',
      'sesion=0',
    ],
    ['ioc', { kind: 'ioc', session_id: 12 }, 'Ver la sesión 12', 'sesion=12'],
  ])(
    'test_hecho_de_%s_con_identificador_enlaza_al_exacto',
    async (_, patch, name, href) => {
      await abrir([event(0, patch)])

      const links = screen.getAllByRole('link', {
        name: `${name}: Hecho 0`,
      })

      // En la lista y en el panel del hecho elegido.
      expect(links).toHaveLength(2)
      for (const link of links) {
        expect(link.getAttribute('href')).toContain(href)
      }
    }
  )

  it('test_hecho_sin_identificador_enlaza_por_ip', async () => {
    await abrir([event(0, { kind: 'dns' })])

    const list = screen.getByRole('list', {
      name: 'Hechos del caso en orden cronológico',
    })

    expect(
      within(list).getByRole('link', { name: 'Ver sesiones de 10.0.0.5' })
    ).toBeInTheDocument()
  })

  it('test_aclara_que_el_orden_no_prueba_causalidad', async () => {
    await abrir([event(0)])

    expect(screen.getByText(/no prueba que uno haya causado/i)).toBeVisible()
    expect(
      screen.getByRole('list', { name: 'Hechos del caso en orden cronológico' })
    ).toHaveTextContent('Hecho 0')
  })
})
