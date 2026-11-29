import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { alertSchema, type Alert } from '@/lib/api/schemas'
import { deriveIndicators } from './derived'

const alerta = (patch: Record<string, unknown>): Alert =>
  alertSchema.parse({
    id: 1,
    rule_id: 'r',
    name: 'Regla',
    severity: 'low',
    ...patch,
  })

const find = (alerts: Alert[], value: string) =>
  deriveIndicators(alerts).items.find((i) => i.value === value)

describe('Indicadores derivados de las alertas', () => {
  it.each([
    ['203.0.113.9', 'ip.addr==203.0.113.9'],
    ['2001:db8::1', 'ipv6.addr==2001:db8::1'],
  ])('test_ip_%s_arma_su_filtro', (ip, filter) => {
    expect(find([alerta({ dst_ip: ip })], ip)?.filter).toBe(filter)
  })

  it('test_dominio_valido_arma_filtro_dns', () => {
    const found = find(
      [alerta({ evidence: { query: 'a.evil.example' } })],
      'a.evil.example'
    )

    expect(found?.filter).toBe('dns.qry.name=="a.evil.example"')
  })

  it.each([
    ['ip con filtro pegado', { dst_ip: '1.2.3.4 || tcp' }],
    ['ip fuera de rango', { dst_ip: '999.1.1.1' }],
    ['ipv6 falsa', { dst_ip: ':::::' }],
    ['dominio', { evidence: { query: 'a" || frame || "' } }],
    ['sni', { evidence: { sni: 'a\nb' } }],
    ['ja4', { evidence: { ja4: 'x" or 1' } }],
    ['hash', { evidence: { sha256: 'zz' } }],
    ['agente', { evidence: { user_agent: 'curl‮\n' } }],
    [
      'tipo',
      { evidence: { query: { a: 1 }, sample_domains: [['x.example']] } },
    ],
  ])('test_valor_hostil_en_%s_se_omite', (_caso, patch) => {
    expect(deriveIndicators([alerta(patch)]).items).toEqual([])
  })

  it('test_valor_repetido_se_agrupa_con_sus_alertas', () => {
    const { items } = deriveIndicators([
      alerta({ id: 1, dst_ip: '203.0.113.9' }),
      alerta({ id: 2, name: 'Otra', dst_ip: '203.0.113.9' }),
    ])

    expect(items).toHaveLength(1)
    expect(items[0].alerts).toEqual(['Regla', 'Otra'])
  })

  it('test_huella_sin_campo_de_wireshark_no_inventa_filtro', () => {
    const sha = 'a'.repeat(64)

    expect(
      find([alerta({ evidence: { sha256: sha } })], sha)?.filter
    ).toBeNull()
  })

  it('test_pantalla_avisa_que_listado_no_es_malicioso', async () => {
    await renderRoute('/capturas/indicadores', { capture: true })

    const table = await screen.findByRole('table', {
      name: 'Indicadores de las alertas',
    })

    expect(within(table).getAllByRole('row').length).toBeGreaterThan(1)
    expect(screen.getByText(/no significa que sea malicioso/i)).toBeVisible()
  })

  it('test_pantalla_con_muchos_valores_dice_cuantos_quedan_fuera', async () => {
    const many = Array.from({ length: 130 }, (_, i) =>
      alerta({ id: i, dst_ip: `10.0.1.${i}` })
    )
    server.use(http.get('/api/alerts', () => HttpResponse.json(many)))

    await renderRoute('/capturas/indicadores', { capture: true })

    expect(await screen.findByText(/quedan 30 fuera/i)).toBeVisible()
  })

  it('test_pantalla_sin_captura_no_pide_alertas', async () => {
    await renderRoute('/capturas/indicadores')

    expect(await screen.findByText(/abrí una captura para ver/i)).toBeVisible()
  })
})
