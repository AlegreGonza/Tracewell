// País y red (ASN) de una IP según la base local del usuario.
import { useIpDatabase } from '@/lib/api/queries'
import { type Geo } from '@/lib/api/schemas'
import { HelpTip } from '@/components/help-tip'

/** Solo lo que se sabe; el texto viene de un archivo y se muestra como texto. */
// eslint-disable-next-line react-refresh/only-export-components
export function geoText({ country, asn, org }: Geo): string {
  return [country && `País ${country}`, asn !== null && `AS${asn}`, org]
    .filter(Boolean)
    .join(' · ')
}

/** Va junto a todo dato geo: alcance y, si la base la exige (CC BY), su atribución. */
export function GeoNotes() {
  const attribution = useIpDatabase().data?.attribution
  return (
    <p className='flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground'>
      <span>
        País y red según tu base local: son aproximados y no dicen quién usó la
        IP.
      </span>
      <HelpTip topic='geo' />
      {attribution && (
        <a
          href={attribution.url}
          target='_blank'
          rel='noreferrer noopener'
          className='rounded underline underline-offset-4 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'
        >
          {attribution.text}
        </a>
      )}
    </p>
  )
}
