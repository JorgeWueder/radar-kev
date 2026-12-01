import { useSyncExternalStore } from 'react'
import { Toaster } from 'sonner'

const root = () => document.documentElement
const subscribe = (fn: () => void) => {
  const observer = new MutationObserver(fn)
  observer.observe(root(), { attributes: true, attributeFilter: ['class'] })
  return () => observer.disconnect()
}

/** Los avisos siguen el tema de la aplicación (por defecto `sonner` los dibuja siempre en claro). */
export function ThemedToaster() {
  const dark = useSyncExternalStore(subscribe, () => root().classList.contains('dark'))
  return <Toaster position="bottom-right" theme={dark ? 'dark' : 'light'} />
}
