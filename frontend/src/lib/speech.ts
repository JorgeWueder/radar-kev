// Voz del asistente con la Web Speech API del navegador (sin dependencias). El dictado de Chrome y Edge envía el audio al
// servicio de voz del navegador; la lectura en voz alta usa las voces instaladas.

interface RecognitionEvent {
  results: ArrayLike<ArrayLike<{ transcript: string }> & { isFinal: boolean }>
}
interface Recognition {
  lang: string
  interimResults: boolean
  onresult: ((e: RecognitionEvent) => void) | null
  onerror: ((e: { error: string }) => void) | null
  onend: (() => void) | null
  start(): void
  stop(): void
  abort(): void
}
type RecognitionCtor = new () => Recognition
type SpeechWindow = Window & { SpeechRecognition?: RecognitionCtor; webkitSpeechRecognition?: RecognitionCtor }

const ctor = (): RecognitionCtor | undefined => {
  const w = window as SpeechWindow
  return w.SpeechRecognition ?? w.webkitSpeechRecognition
}

export const canListen = (): boolean => ctor() !== undefined
export const canSpeak = (): boolean => 'speechSynthesis' in window && 'SpeechSynthesisUtterance' in window

const ERRORS: Record<string, string> = {
  'not-allowed': 'El navegador no tiene permiso para usar el micrófono.',
  'service-not-allowed': 'El navegador no permite el dictado en esta página.',
  'audio-capture': 'No se encontró un micrófono.',
  'no-speech': 'No se escuchó nada. Intente de nuevo.',
  network: 'El servicio de voz del navegador no respondió (requiere conexión a internet).',
}

/** Escucha una frase. `onText` recibe lo transcrito hasta ahora y si ya es definitivo. Devuelve cómo detenerla. */
export function listen(handlers: {
  onText: (text: string, final: boolean) => void
  onError: (message: string) => void
  onEnd: () => void
}, lang = 'es-PE'): () => void {
  const Ctor = ctor()
  if (!Ctor) {
    handlers.onError('Este navegador no admite el dictado por voz.')
    handlers.onEnd()
    return () => undefined
  }
  const rec = new Ctor()
  rec.lang = lang
  rec.interimResults = true
  rec.onresult = (e) => {
    const parts = Array.from(e.results)
    handlers.onText(parts.map((r) => r[0].transcript).join('').trim(), parts.every((r) => r.isFinal))
  }
  rec.onerror = (e) => {
    if (e.error !== 'aborted') handlers.onError(ERRORS[e.error] ?? 'No se pudo usar el dictado por voz.')
  }
  rec.onend = handlers.onEnd
  rec.start()
  return () => rec.stop()
}

export function stopSpeaking(): void {
  if (canSpeak()) window.speechSynthesis.cancel()
}

export function speak(text: string, onEnd: () => void, lang = 'es-PE'): void {
  if (!canSpeak()) return onEnd()
  window.speechSynthesis.cancel()
  const u = new SpeechSynthesisUtterance(text)
  u.lang = lang
  const voices = window.speechSynthesis.getVoices()
  u.voice = voices.find((v) => v.lang === lang) ?? voices.find((v) => v.lang.startsWith(lang.slice(0, 2))) ?? null
  u.onend = onEnd
  u.onerror = onEnd
  window.speechSynthesis.speak(u)
}
