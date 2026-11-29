import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { Glossary } from './glossary'

describe('Glosario ilustrado', () => {
  it('test_glosario_abierto_dibuja_los_siete_terminos_sin_leerlos_dos_veces', () => {
    render(<Glossary open onOpenChange={() => {}} />)

    const art = document.querySelectorAll('svg[data-art]')

    // Un dibujo cuya clave no coincida con un término no aparece y baja la cuenta.
    expect(art).toHaveLength(7)
    art.forEach((a) => expect(a).toHaveAttribute('aria-hidden', 'true'))
  })
})
