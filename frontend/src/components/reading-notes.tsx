/** Cómo leer un gráfico o una lista, y qué no se puede concluir. */
export function ReadingNotes({
  look,
  notProve,
}: {
  look: string
  notProve: string
}) {
  return (
    <div className='space-y-1 text-sm text-muted-foreground'>
      <p>
        <strong className='text-foreground'>Qué mirar:</strong> {look}
      </p>
      <p>
        <strong className='text-foreground'>Qué no prueba:</strong> {notProve}
      </p>
    </div>
  )
}
