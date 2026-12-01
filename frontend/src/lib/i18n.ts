// Bilingüe sin dependencias: la clave es el texto en español y en `en/` va su traducción. Si falta, se muestra el español.
// Los textos del servidor se traducen con `en/server.ts`; los archivos de reportes y los datos guardados siguen en español.
import { useSyncExternalStore } from 'react'

import { APP } from './en/app'
import { LAB } from './en/lab'
import { LANDING } from './en/landing'
import { SERVER } from './en/server'
import { SHELL } from './en/shell'

export type Lang = 'es' | 'en'

// Lo de la interfaz manda sobre lo del servidor si una frase coincide.
const EN: Record<string, string> = { ...SERVER, ...SHELL, ...APP, ...LAB, ...LANDING }

// Claves con «{}»: textos con cifras o nombres en medio. Primero la más específica.
const escape = (t: string) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const literal = (k: string) => k.replaceAll('{}', '').replace(/\s/g, '').length
const PATTERNS = Object.keys(EN)
  .filter((k) => k.includes('{}') && literal(k) >= 5)
  .sort((a, b) => literal(b) - literal(a))
  .map((k) => {
    const body = k.split('{}').map(escape).join('(.+?)')
    // `head`: la frase al comienzo de un texto más largo (el servidor concatena oraciones).
    return { whole: new RegExp(`^${body}$`, 's'), head: k.endsWith('{}') ? null : new RegExp(`^${body}(?=\\s)`, 's'), out: EN[k] }
  })
const SENTENCES = Object.keys(EN).filter((k) => !k.includes('{}') && k.length >= 15).sort((a, b) => b.length - a.length)
const memo = new Map<string, string>()

const fill = (out: string, m: RegExpExecArray) => {
  let i = 1
  return out.replace(/\{\}/g, () => english(m[i++] ?? ''))
}

function find(core: string): string | undefined {
  if (EN[core] !== undefined) return EN[core]
  for (const { whole, out } of PATTERNS) {
    const m = whole.exec(core)
    if (m) return fill(out, m)
  }
  // Varias oraciones seguidas: la primera conocida y luego el resto.
  for (const { head, out } of PATTERNS) {
    const m = head?.exec(core)
    if (m) return `${fill(out, m)} ${english(core.slice(m[0].length).trim())}`
  }
  const first = SENTENCES.find((k) => core.startsWith(`${k} `))
  if (first) return `${EN[first]} ${english(core.slice(first.length).trim())}`
  // Datos unidos con «·»: cada parte por separado (las que son nombres o cifras quedan igual).
  const dots = core.split(' · ')
  if (dots.length > 1) {
    const done = dots.map((x) => english(x))
    if (done.some((x, i) => x !== dots[i])) return done.join(' · ')
  }
  // Listas del tipo «a; b», «a y b» o «a: b», solo si se conocen todas las partes.
  for (const [sep, joined] of [['; ', '; '], [' y ', ' and '], [': ', ': ']]) {
    const parts = core.split(sep)
    if (parts.length > 1 && parts.every((x) => EN[x.replace(/\.$/, '')] !== undefined || EN[x] !== undefined)) {
      return parts.map((x) => EN[x] ?? `${EN[x.replace(/\.$/, '')]}.`).join(joined)
    }
  }
  return undefined
}

function english(text: string): string {
  const hit = memo.get(text)
  if (hit !== undefined) return hit
  const found = find(text.replace(/\s+/g, ' ').trim())
  // Conserva los espacios de los extremos: separan este fragmento de los valores vecinos.
  const result = found === undefined ? text : `${/^\s/.test(text) ? ' ' : ''}${found}${/\s$/.test(text) ? ' ' : ''}`
  if (memo.size < 5000) memo.set(text, result)
  return result
}

const read = (): Lang => {
  try {
    return localStorage.getItem('lang') === 'en' ? 'en' : 'es'
  } catch {
    return 'es'
  }
}

let current: Lang = read()
const listeners = new Set<() => void>()
const subscribe = (fn: () => void) => {
  listeners.add(fn)
  return () => { listeners.delete(fn) }
}

export function setLang(lang: Lang): void {
  current = lang
  document.documentElement.lang = lang
  try {
    localStorage.setItem('lang', lang)
  } catch {
    // almacenamiento no disponible: el idioma solo vale para esta sesión
  }
  listeners.forEach((fn) => fn())
}

export const translate = (text: string, lang: Lang): string => (lang === 'en' ? english(text) : text)
export const currentLang = (): Lang => current

export function useI18n() {
  const lang = useSyncExternalStore(subscribe, () => current)
  return {
    lang,
    t: (text: string) => translate(text, lang),
    speechLang: lang === 'en' ? 'en-US' : 'es-PE',
    toggle: () => setLang(lang === 'en' ? 'es' : 'en'),
  }
}

document.documentElement.lang = current
