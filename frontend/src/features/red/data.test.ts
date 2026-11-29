import { fixtures } from '@/test/fixtures'
import { describe, expect, it } from 'vitest'
import { type Network } from '@/lib/api/schemas'
import {
  activeFlows,
  chordLayout,
  directionShares,
  encryptionShares,
  mapLayout,
  percents,
  percentText,
  REST,
  sankeyLayout,
  serviceShares,
  topGroups,
} from './data'

const data = fixtures.network as Network
const everything = 6000 + 3200 + 400 + 400
const sum = (xs: { value: number }[]) => xs.reduce((a, x) => a + x.value, 0)
const manyClients = Array.from({ length: 40 }, (_, i) => ({
  ...data.flows[0],
  client: `10.0.1.${i}`,
}))

describe('datos de Ver la red', () => {
  it('test_top_grupos_con_mas_claves_que_el_tope_junta_el_resto', () => {
    const group = topGroups(
      [
        ['a', 5],
        ['b', 9],
        ['c', 2],
        ['d', 1],
      ],
      2,
      'equipos'
    )

    expect(['a', 'b', 'c', 'd'].map(group)).toEqual([
      'a',
      'b',
      'Otros equipos (2)',
      'Otros equipos (2)',
    ])
  })

  it.each([
    ['servicio', serviceShares],
    ['sentido', directionShares],
    ['cifrado', encryptionShares],
  ])('test_reparto_por_%s_con_resto_suma_todo_el_trafico', (_, shares) => {
    expect(sum(shares(data))).toBe(everything)
  })

  it('test_sankey_con_resto_cada_columna_suma_el_total', () => {
    const { nodes } = sankeyLayout(data)

    for (const column of [0, 1, 2]) {
      const mine = nodes.filter((n) => n.column === column)
      expect(sum(mine)).toBe(everything)
      expect(mine.map((n) => n.name)).toContain(REST)
    }
  })

  it('test_sankey_con_muchos_equipos_limita_los_nodos', () => {
    const { nodes } = sankeyLayout({ ...data, flows: manyClients })

    expect(nodes.filter((n) => n.column === 0).length).toBeLessThanOrEqual(10)
  })

  it('test_cuerdas_con_resto_dibuja_solo_el_trafico_detallado', () => {
    const { ribbons } = chordLayout(data)

    expect(sum(ribbons)).toBe(everything - 400)
  })

  it('test_mapa_con_demasiados_equipos_prioriza_alertas_y_cuenta_lo_omitido', () => {
    const alerted = { ...data.flows[1], sent: 1, received: 0 }

    const map = mapLayout([...manyClients, alerted])

    expect(map.nodes.map((n) => n.ip)).toContain('10.0.0.23')
    expect(map.hiddenNodes).toBeGreaterThan(0)
    expect(map.hiddenFlows).toBeGreaterThan(0)
  })

  it('test_reproduccion_en_un_tramo_deja_solo_los_flujos_activos', () => {
    const servers = activeFlows(data, 3).map((f) => f.server)

    expect(servers).toEqual(['203.0.113.10'])
  })

  it('test_porcentajes_redondeados_suman_cien', () => {
    expect(percents([1, 1, 1])).toEqual([34, 33, 33])
    expect(percents([0, 0])).toEqual([0, 0])
  })

  it('test_texto_de_porcentaje_nunca_redondea_a_todo_o_nada', () => {
    expect(percentText(999, 1000)).toBe('>99 %')
    expect(percentText(1, 1000)).toBe('<1 %')
    expect(percentText(1000, 1000)).toBe('100 %')
  })
})
