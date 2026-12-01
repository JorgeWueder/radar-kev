import { Bug, HardDrives, Microphone, PaperPlaneRight, SpeakerHigh, Sparkle, Stop, Target, Ticket, Warning } from '@phosphor-icons/react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'

import { AiBadge } from '../components/AiBadge'
import { Button, EmptyState, PageHeader, Panel, StatusBadge } from '../components/ui'
import { api, ApiError } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { canListen, canSpeak, listen, speak, stopSpeaking } from '../lib/speech'

interface Answer {
  respuesta: string
  citas: { cve_id: string | null; hostname: string | null }[]
  sin_datos: boolean
  advertencias: string[]
}
interface Turn { role: 'user' | 'assistant'; content: string; answer?: Answer; error?: string }

const EXAMPLES: Array<[typeof Warning, string]> = [
  [Warning, '¿Qué activos críticos tienen CVEs en KEV con SLA vencido?'],
  [HardDrives, '¿Cuáles son los 3 activos más expuestos?'],
  [Target, '¿Cuántos CVEs de KEV hay presentes en mi entorno y cuántos son nuevos esta semana?'],
  [Ticket, '¿Qué tickets críticos están abiertos?'],
]

export default function Assistant() {
  const { t: tr, speechLang } = useI18n()
  const status = useQuery({ queryKey: ['ai-status'], queryFn: () => api.get<{ enabled: boolean; provider: string; model: string }>('/ai/status') })
  const [turns, setTurns] = useState<Turn[]>([])
  const [q, setQ] = useState('')
  const end = useRef<HTMLDivElement>(null)
  const [listening, setListening] = useState(false)
  const [voiceError, setVoiceError] = useState('')
  const [reading, setReading] = useState<string | null>(null)
  const stopListening = useRef<() => void>(() => undefined)
  const byVoice = useRef(false) // una pregunta hecha por voz se responde también en voz alta

  const read = (text: string) => {
    setReading(text)
    speak(text, () => setReading((r) => (r === text ? null : r)), speechLang)
  }
  const silence = () => { stopSpeaking(); setReading(null) }
  useEffect(() => () => { stopListening.current(); stopSpeaking() }, [])

  const ask = useMutation({
    mutationFn: (question: string) =>
      api.post<Answer>('/ai/assistant/chat', {
        question,
        history: turns.filter((t) => !t.error).slice(-6).map((t) => ({ role: t.role, content: t.content })),
      }),
    onSuccess: (a) => {
      setTurns((t) => [...t, { role: 'assistant', content: a.respuesta, answer: a }])
      if (byVoice.current) read(a.respuesta)
    },
    onError: (e: Error) =>
      setTurns((t) => [...t, { role: 'assistant', content: '', error: e instanceof ApiError && e.status === 503 ? 'La IA no está disponible en este momento. El resto del sistema sigue funcionando.' : e.message }]),
  })

  useEffect(() => { end.current?.scrollIntoView({ block: 'end' }) }, [turns, ask.isPending])

  const send = (question: string, spoken = false) => {
    const text = question.trim()
    if (!text || ask.isPending || status.data?.enabled === false) return
    byVoice.current = spoken
    silence()
    setTurns((t) => [...t, { role: 'user', content: text }])
    setQ('')
    ask.mutate(text)
  }

  const dictate = () => {
    if (listening) return stopListening.current()
    silence()
    setVoiceError('')
    setListening(true)
    let heard = ''
    let failed = false
    stopListening.current = listen({
      onText: (text) => { heard = text.slice(0, 500); setQ(heard) },
      onError: (message) => { failed = true; setVoiceError(message) },
      onEnd: () => { setListening(false); if (!failed && heard) send(heard, true) },
    }, speechLang)
  }

  return (
    <>
      <PageHeader
        title={tr('Asistente de consulta')}
        subtitle={status.data ? `${tr('Modelo')} ${status.data.provider === 'ollama' ? tr('local') : status.data.provider}: ${status.data.model}. ${tr('Solo consulta datos del radar (herramientas de solo lectura) y respeta los permisos de su rol.')}` : tr('Pregunte en lenguaje natural sobre exposición, SLA y tickets.')}
      />
      {status.data && !status.data.enabled && (
        <p role="status" className="mb-3 rounded-md bg-warn-soft px-3 py-2 text-[13px] text-warn">{tr('El asistente de IA no está activo en esta instalación (solo en la local). El resto del radar funciona igual.')}</p>
      )}
      <Panel className="flex min-h-[420px] flex-col">
        <div className="flex-1 space-y-4 overflow-y-auto p-4" aria-live="polite">
          {turns.length === 0 && (
            <EmptyState
              icon={Sparkle}
              title={tr('Pregunte sobre su exposición')}
              hint={tr('Responde solo con datos del radar y cita de dónde salen. Pruebe con una de estas preguntas:')}
              action={
                <div className="mt-2 grid w-full max-w-[760px] gap-3 text-left sm:grid-cols-2">
                  {EXAMPLES.map(([Icon, e]) => (
                    <button
                      key={e}
                      type="button"
                      onClick={() => send(tr(e))}
                      className="flex items-start gap-3 rounded-[20px] border border-line bg-surface p-4 text-left text-[13px] transition-[transform,background-color,border-color] duration-150 hover:border-line-strong hover:bg-sunken active:scale-[0.98] pointer-coarse:min-h-11"
                    >
                      <Icon size={18} className="mt-0.5 shrink-0 text-muted" aria-hidden />
                      {tr(e)}
                    </button>
                  ))}
                </div>
              }
            />
          )}
          {turns.map((t, i) => (
            <div key={i} className={t.role === 'user' ? 'flex justify-end' : ''}>
              {t.role === 'user' ? (
                <p className="max-w-[80%] rounded-lg bg-sunken px-3 py-2 text-[13px]">{t.content}</p>
              ) : t.error ? (
                <p role="alert" className="flex max-w-[85%] items-start gap-2 rounded-lg bg-danger-soft px-3 py-2 text-[13px] text-danger"><Warning size={16} className="mt-0.5 shrink-0" aria-hidden /> {tr(t.error)}</p>
              ) : (
                <div className="max-w-[85%] space-y-2">
                  <AiBadge model={status.data?.model} />
                  <p className="whitespace-pre-line break-words text-[13px]">{t.content}</p>
                  {canSpeak() && (
                    <Button type="button" onClick={() => (reading === t.content ? silence() : read(t.content))}>
                      {reading === t.content ? <Stop size={14} aria-hidden /> : <SpeakerHigh size={14} aria-hidden />}
                      {tr(reading === t.content ? 'Detener' : 'Escuchar')}
                    </Button>
                  )}
                  {t.answer?.sin_datos && <StatusBadge kind="neutral">{tr('Sin datos suficientes')}</StatusBadge>}
                  {t.answer && t.answer.advertencias.length > 0 && (
                    <ul className="rounded-md bg-warn-soft px-3 py-2 text-[12px] text-warn">
                      {t.answer.advertencias.map((a) => <li key={a}>{a}</li>)}
                    </ul>
                  )}
                  {t.answer && t.answer.citas.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-[12px] text-muted">
                      <span>{tr('Fuentes citadas:')}</span>
                      {t.answer.citas.map((c) => (
                        <Link
                          key={`${c.cve_id}${c.hostname}`}
                          to={c.cve_id ? `/kev?q=${c.cve_id}` : `/activos?q=${c.hostname}`}
                          className="inline-flex items-center gap-1 rounded-full bg-sunken px-2 py-0.5 font-mono text-ink transition-colors duration-150 hover:bg-control"
                        >
                          {c.cve_id ? <Bug size={12} aria-hidden /> : <HardDrives size={12} aria-hidden />}
                          {c.cve_id ?? c.hostname}
                        </Link>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          ))}
          {ask.isPending && <p role="status" className="text-[13px] text-muted">{tr('Consultando los datos del radar…')}</p>}
          <div ref={end} />
        </div>
        {(listening || voiceError) && (
          <p role="status" className={`border-t border-line px-3 pt-2 text-[12px] ${voiceError && !listening ? 'text-danger' : 'text-muted'}`}>
            {tr(listening ? 'Escuchando… hable y haga una pausa para enviar.' : voiceError)}
          </p>
        )}
        <form className="flex gap-2 border-t border-line p-3" onSubmit={(e) => { e.preventDefault(); send(q) }}>
          <input aria-label={tr('Pregunta')} value={q} maxLength={500} onChange={(e) => setQ(e.target.value)} placeholder={tr('Escriba su pregunta…')} className="h-9 pointer-coarse:h-11 flex-1 rounded-md border border-line-strong bg-surface px-3 text-[13px]" />
          {canListen() && (
            <Button type="button" onClick={dictate} disabled={ask.isPending || status.data?.enabled === false} aria-pressed={listening} aria-label={tr(listening ? 'Detener el dictado' : 'Preguntar por voz')} title={tr('El dictado usa el servicio de voz del navegador')} className="!h-9">
              {listening ? <Stop size={15} weight="bold" aria-hidden /> : <Microphone size={15} weight="bold" aria-hidden />} {tr(listening ? 'Detener' : 'Hablar')}
            </Button>
          )}
          <Button type="submit" variant="primary" disabled={!q.trim() || ask.isPending || status.data?.enabled === false} className="!h-9"><PaperPlaneRight size={15} weight="bold" /> {tr('Enviar')}</Button>
        </form>
      </Panel>
    </>
  )
}
