// Bilingüe sin dependencias: la clave es el texto en español y en `en/` va su traducción. Si falta, se muestra el español.
// Los textos que genera el servidor (lecturas, errores, reportes, respuestas de la IA) siguen en español.
import { useSyncExternalStore } from 'react'

import { APP } from './en/app'
import { LAB } from './en/lab'
import { LANDING } from './en/landing'
import { SHELL } from './en/shell'

export type Lang = 'es' | 'en'

const EN: Record<string, string> = { ...SHELL, ...APP, ...LAB, ...LANDING }

// Claves con «{}»: textos con cifras o nombres en medio.
const PATTERNS = Object.keys(EN)
  .filter((k) => k.includes('{}'))
  .sort((a, b) => b.replaceAll('{}', '').length - a.replaceAll('{}', '').length) // primero la más específica
  .map((k) => ({
    re: new RegExp(`^${k.split('{}').map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('(.+?)')}$`, 's'),
    out: EN[k],
  }))
const memo = new Map<string, string>()

function english(text: string): string {
  const hit = memo.get(text)
  if (hit !== undefined) return hit
  const core = text.replace(/\s+/g, ' ').trim()
  let found: string | undefined = EN[core]
  if (found === undefined) {
    for (const { re, out } of PATTERNS) {
      const m = re.exec(core)
      if (m) {
        let i = 1
        found = out.replace(/\{\}/g, () => english(m[i++] ?? ''))
        break
      }
    }
  }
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
