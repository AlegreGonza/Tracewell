import { renderRoute, renderWithProviders } from '@/test/render'
import { server } from '@/test/server'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import { alertSchema, type Alert } from '@/lib/api/schemas'
import { buildAttackColumns, RULE_TECHNIQUES } from './attack'
import { AlertDetail } from './components/alert-detail'
import { buildStory } from './story'

const alerta = (patch: Record<string, unknown> = {}): Alert =>
  alertSchema.parse({
    id: 1,
    rule_id: 'port_scan',
    name: 'Escaneo de puertos',
    severity: 'high',
    src_ip: '10.0.0.5',
    dst_ip: '10.0.0.9',
    first_ts: 1700000000,
    evidence: { distinct_ports: 17, sample_ports: [22, 80], threshold: 15 },
    mitre_technique: 'T1046',
    mitre_name: 'Network Service Discovery',
    mitre_tactic: 'Discovery',
    ...patch,
  })

// Sin tipos de Node en la app: se declara solo lo que usa la prueba.
const fs = await vi.importActual<{
  readdirSync: (dir: string) => string[]
  readFileSync: (path: string, encoding: 'utf-8') => string
}>('node:fs')
// Vitest corre en `frontend/`; las reglas están al lado.
const yamls = fs
  .readdirSync('../rules')
  .filter((file) => file.endsWith('.yaml'))
  .map((file) => fs.readFileSync(`../rules/${file}`, 'utf-8'))

describe('Catálogo MITRE de las reglas', () => {
  it('test_catalogo_contra_los_yaml_coincide_exacto', () => {
    const fromYaml = yamls.map((text) => {
      const field = (re: RegExp) => re.exec(text)?.[1].trim()
      return [
        field(/^id:\s*(.+)$/m),
        {
          technique: field(/^ {2}technique:\s*(.+)$/m),
          name: field(/^ {2}name:\s*"?([^"\r\n]+)"?/m),
          tactic: field(/^ {2}tactic:\s*(.+)$/m),
        },
      ]
    })

    expect(fromYaml.length).toBeGreaterThan(0)
    expect(RULE_TECHNIQUES).toEqual(Object.fromEntries(fromYaml))
  })

  it('test_columnas_con_regla_sin_alertas_da_casillero_inactivo', () => {
    const rules = [{ id: 'syn_flood', name: 'Inundación SYN', custom: false }]

    const impact = buildAttackColumns([], rules).find((c) => c.key === 'Impact')

    expect(impact?.alerts).toBe(0)
    expect(impact?.techniques).toMatchObject([
      { id: 'T1498', count: 0, severity: null, rules: ['Inundación SYN'] },
    ])
  })

  it('test_columnas_con_regla_propia_desconocida_no_inventa_tecnica', () => {
    const rules = [{ id: 'mia', name: 'Mi regla', custom: true }]

    const all = buildAttackColumns([], rules).flatMap((c) => c.techniques)

    expect(all).toEqual([])
  })
})

describe('Matriz MITRE', () => {
  const abrir = async () => {
    server.use(http.get('/api/alerts', () => HttpResponse.json([alerta()])))
    const r = await renderRoute('/capturas/alertas', { capture: true })
    await screen.findByRole('button', { name: /^T1498 .*sin alertas/i })
    return r
  }

  it('test_matriz_con_alertas_marca_activas_con_texto', async () => {
    await abrir()

    expect(
      screen.getByRole('button', { name: /^T1046 .*activa, 1 alerta/i })
    ).toHaveTextContent(/Activa/)
  })

  it('test_matriz_al_elegir_inactiva_explica_sin_filtrar_la_tabla', async () => {
    const { router } = await abrir()

    await userEvent.click(
      screen.getByRole('button', { name: /^T1498 .*sin alertas/i })
    )

    const detail = screen.getByRole('region', { name: 'Detalle de la técnica' })
    expect(detail).toHaveTextContent('Inundación SYN')
    expect(detail).toHaveTextContent(/no significa que no haya ocurrido/i)
    expect(within(detail).getByRole('link')).toHaveAttribute(
      'href',
      'https://attack.mitre.org/techniques/T1498/'
    )
    expect(router.state.location.search).not.toHaveProperty('technique')
  })

  it('test_matriz_al_elegir_activa_filtra_y_muestra_evidencia', async () => {
    const { router } = await abrir()

    await userEvent.click(
      screen.getByRole('button', { name: /^T1046 .*activa/i })
    )

    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({ technique: 'T1046' })
    )
    const detail = screen.getByRole('region', { name: 'Detalle de la técnica' })
    expect(detail).toHaveTextContent('10.0.0.5 → 10.0.0.9')
    expect(detail).toHaveTextContent('Puertos distintos contados: 17')
    await userEvent.click(
      within(detail).getByRole('button', { name: /Ver la alerta/ })
    )
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
  })

  it('test_alertas_sin_ninguna_no_se_presenta_como_captura_limpia', async () => {
    server.use(http.get('/api/alerts', () => HttpResponse.json([])))

    await renderRoute('/capturas/alertas', { capture: true })

    expect(
      await screen.findByText(/no significa que esté limpia/i)
    ).toBeVisible()
  })
})

describe('Historia de la alerta', () => {
  it('test_historia_con_evidencia_mal_tipada_la_ignora', () => {
    const story = buildStory(
      alerta({
        evidence: { distinct_ports: 'ZZINYECTADO', reasons: 'ZZINYECTADO' },
      })
    )

    expect(JSON.stringify(story)).not.toContain('ZZINYECTADO')
    expect(story[1].seen).toEqual([])
  })

  it('test_historia_con_varios_origenes_no_acusa_a_uno_solo', () => {
    const [who] = buildStory(
      alerta({ rule_id: 'syn_flood', evidence: { distinct_sources: 40 } })
    )

    expect(who.happened).toMatch(/40 direcciones de origen/)
  })

  it('test_historia_regla_desconocida_no_afirma_ataque', () => {
    const story = buildStory(alerta({ rule_id: 'mia', evidence: {} }))

    expect(story[1].notProve).toMatch(/solo coincidió/)
  })

  it('test_historia_sin_sesiones_cargadas_no_inventa_cantidades', () => {
    const story = buildStory(alerta())

    expect(story[2].seen).toEqual([])
  })

  it('test_detalle_pasa_de_paso_y_ofrece_todos_en_texto', async () => {
    await renderWithProviders(
      <AlertDetail alert={alerta()} onClose={() => {}} />,
      { capture: true }
    )
    const story = await screen.findByRole('region', {
      name: 'Historia de la alerta',
    })

    await userEvent.click(
      within(story).getByRole('button', { name: /2\. Qué contó la regla/ })
    )

    const current = within(story).getByTestId('story-step')
    expect(current).toHaveTextContent('Puertos distintos contados: 17')
    expect(current).toHaveTextContent('Qué no prueba')
    expect(
      within(story).getByRole('list', {
        name: 'Todos los pasos en texto',
        hidden: true,
      }).children
    ).toHaveLength(4)
  })
})
