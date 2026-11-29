import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import { type Artifacts } from '@/lib/api/schemas'

const PATH = '/capturas/archivos'

const file: Artifacts['artifacts'][number] = {
  id: 1,
  protocol: 'FTP',
  direction: 'descarga',
  name: 'informe.pdf',
  safe_name: 'informe.pdf',
  kind: 'PDF',
  client_ip: '192.0.2.10',
  server_ip: '192.0.2.20',
  client_port: 50000,
  server_port: 21,
  size: 2048,
  expected_size: 2048,
  first_packet: 7,
  sha256: 'a'.repeat(64),
  complete: true,
  risky: false,
  issues: [],
}

function respond(patch: Partial<Artifacts> = {}) {
  server.use(
    http.get('/api/artifacts', () =>
      HttpResponse.json({
        artifacts: [file],
        capped: false,
        unsupported: {},
        ...patch,
      })
    )
  )
}

const open = () => renderRoute(PATH, { capture: true })

const card = (name: string) => screen.findByRole('listitem', { name })

/** Anota las rutas para las que se pidió un ticket de descarga. */
function spyTickets() {
  const paths: string[] = []
  server.use(
    http.post('/api/download-ticket', async ({ request }) => {
      paths.push(((await request.json()) as { path: string }).path)
      return HttpResponse.json({ ticket: 't', query: 'ticket' })
    })
  )
  return paths
}

describe('Archivos transferidos', () => {
  it('test_menu_con_captura_enlaza_la_pantalla', async () => {
    respond()
    await open()

    expect(
      await screen.findByRole('link', { name: 'Archivos transferidos' })
    ).toHaveAttribute('href', PATH)
  })

  it('test_pantalla_sin_captura_invita_a_abrir_una', async () => {
    await renderRoute(PATH)

    expect(await screen.findByTestId('empty-capture')).toBeInTheDocument()
  })

  it('test_pantalla_mientras_carga_avisa_que_puede_tardar', async () => {
    server.use(http.get('/api/artifacts', () => delay('infinite')))
    await open()

    expect(
      await screen.findByText(/segunda pasada.*puede tardar/)
    ).toBeInTheDocument()
  })

  it('test_pantalla_avisa_malware_y_extraccion_sin_validar', async () => {
    respond()
    await open()

    expect(await screen.findByText(/puede ser malware/)).toBeInTheDocument()
    expect(
      screen.getByText(/todavía no se validó con capturas reales/)
    ).toHaveTextContent(/verificá el hash/)
  })

  it('test_archivo_con_nombre_hostil_se_muestra_como_texto', async () => {
    const name = '..\\..\\<img src=x onerror=alert(1)>.exe'
    respond({ artifacts: [{ ...file, name }] })
    await open()

    const item = await card(name)

    expect(within(item).getByText(name)).toBeInTheDocument()
    expect(item.querySelector('img')).toBeNull()
  })

  it('test_archivo_incompleto_no_muestra_hash_ni_descarga', async () => {
    respond({
      artifacts: [
        {
          ...file,
          complete: false,
          sha256: 'b'.repeat(64),
          issues: ['huecos', 'constructor'],
        },
      ],
    })
    await open()

    const item = await card(file.name)

    expect(item).toHaveTextContent('Faltan bytes en la captura')
    expect(item).toHaveTextContent('constructor')
    expect(item).not.toHaveTextContent('b'.repeat(64))
    expect(
      within(item).queryByRole('button', { name: /Descargar/ })
    ).not.toBeInTheDocument()
  })

  it('test_descarga_pide_confirmacion_antes_del_ticket', async () => {
    const paths = spyTickets()
    respond()
    const user = userEvent.setup()
    await open()

    await user.click(
      within(await card(file.name)).getByRole('button', { name: /Descargar/ })
    )
    const dialog = await screen.findByRole('alertdialog', {
      name: '¿Descargar este archivo?',
    })
    expect(dialog).toHaveTextContent(/puede ser malware/)
    expect(paths).toEqual([])
    await user.click(within(dialog).getByRole('button', { name: 'Descargar' }))

    await waitFor(() => expect(paths).toEqual(['/api/artifacts/1/body']))
  })

  it('test_descarga_sugiere_un_nombre_bin_que_no_se_ejecuta_solo', async () => {
    const names: string[] = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement
    ) {
      if (this.download) names.push(this.download)
    })
    respond({ artifacts: [{ ...file, safe_name: 'tool.exe' }] })
    const user = userEvent.setup()
    await open()

    await user.click(
      within(await card(file.name)).getByRole('button', { name: /Descargar/ })
    )
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Descargar',
      })
    )

    await waitFor(() => expect(names).toEqual(['tool.exe.bin']))
  })

  it('test_descarga_de_archivo_riesgoso_pide_una_confirmacion_mas_fuerte', async () => {
    respond({ artifacts: [{ ...file, risky: true }] })
    const user = userEvent.setup()
    await open()

    await user.click(
      within(await card(file.name)).getByRole('button', { name: /Descargar/ })
    )

    const dialog = await screen.findByRole('alertdialog', {
      name: '¡Cuidado! Este archivo puede ejecutar código',
    })
    expect(
      within(dialog).getByRole('button', { name: 'Descargar igual' })
    ).toBeInTheDocument()
  })

  it('test_lista_vacia_no_afirma_que_no_hubo_transferencias', async () => {
    respond({ artifacts: [] })
    await open()

    expect(
      await screen.findByText(/no prueba que no hubo transferencias/)
    ).toBeInTheDocument()
  })

  it('test_tope_y_no_soportado_se_avisan_aunque_no_haya_archivos', async () => {
    respond({
      artifacts: [],
      capped: true,
      unsupported: { smb_cifrado: 2, ftps: 1 },
    })
    await open()

    expect(await screen.findByText(/se llegó a un tope/)).toBeInTheDocument()
    expect(screen.getByText(/SMB cifrado.*: 2/)).toBeInTheDocument()
    expect(screen.getByText(/FTPS.*: 1/)).toBeInTheDocument()
  })
})
