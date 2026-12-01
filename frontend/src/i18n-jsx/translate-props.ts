// Traduce al dibujar: el JSX de la aplicación pasa por aquí (ver `jsxImportSource` en vite.config.ts), así los textos y
// las propiedades visibles salen del diccionario sin envolverlos uno a uno. En español no hace nada.
// Nunca se traduce `value`, `name` ni las claves: son datos o identificadores.
import { currentLang, translate } from '../lib/i18n'

const PROPS = ['children', 'title', 'subtitle', 'hint', 'label', 'placeholder', 'aria-label', 'alt', 'description', 'caption', 'empty']

const one = (v: unknown): unknown => (typeof v === 'string' ? translate(v, 'en') : v)
const deep = (v: unknown): unknown => (Array.isArray(v) ? v.map(deep) : one(v))

export function translateProps<P>(type: unknown, props: P): P {
  if (currentLang() === 'es' || !props || type === 'style' || type === 'script') return props
  const source = props as Record<string, unknown>
  let out: Record<string, unknown> | null = null
  for (const key of PROPS) {
    const value = source[key]
    if (typeof value !== 'string' && !(key === 'children' && Array.isArray(value))) continue
    out ??= { ...source }
    out[key] = deep(value)
    // Un <option> sin `value` enviaría el texto traducido al servidor: se conserva el original como valor.
    if (type === 'option' && key === 'children' && source.value === undefined) {
      out.value = Array.isArray(value) ? value.join('') : value
    }
  }
  return (out ?? source) as P
}
