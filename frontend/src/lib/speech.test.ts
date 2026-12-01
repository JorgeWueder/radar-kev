import { afterEach, describe, expect, it, vi } from 'vitest'

import { canListen, listen } from './speech'

describe('voz del asistente', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('avisa cuando el navegador no tiene dictado', () => {
    const onError = vi.fn()
    const onEnd = vi.fn()
    expect(canListen()).toBe(false)
    listen({ onText: vi.fn(), onError, onEnd })
    expect(onError).toHaveBeenCalledWith('Este navegador no admite el dictado por voz.')
    expect(onEnd).toHaveBeenCalled()
  })

  it('entrega la transcripción en español y traduce los errores', () => {
    let rec!: FakeRecognition
    class FakeRecognition {
      lang = ''
      interimResults = false
      onresult: ((e: unknown) => void) | null = null
      onerror: ((e: { error: string }) => void) | null = null
      onend: (() => void) | null = null
      start = vi.fn()
      stop = vi.fn()
      abort = vi.fn()
      constructor() {
        // eslint-disable-next-line @typescript-eslint/no-this-alias
        rec = this
      }
    }
    vi.stubGlobal('webkitSpeechRecognition', FakeRecognition)
    const onText = vi.fn()
    const onError = vi.fn()
    listen({ onText, onError, onEnd: vi.fn() })
    expect(rec.lang).toBe('es-PE')
    rec.onresult?.({ results: [Object.assign([{ transcript: 'qué tickets ' }], { isFinal: true }), Object.assign([{ transcript: 'hay' }], { isFinal: false })] })
    expect(onText).toHaveBeenCalledWith('qué tickets hay', false)
    rec.onerror?.({ error: 'not-allowed' })
    expect(onError).toHaveBeenCalledWith('El navegador no tiene permiso para usar el micrófono.')
  })
})
