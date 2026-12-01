// Los avisos de `sonner` los dibuja la librería, fuera de nuestro JSX: se traducen aquí.
import { toast as base } from 'sonner'

import { currentLang, translate } from './i18n'

const tr = (m: string) => translate(m, currentLang())

export const toast = {
  success: (m: string) => base.success(tr(m)),
  error: (m: string) => base.error(tr(m)),
  info: (m: string) => base.info(tr(m)),
  warning: (m: string) => base.warning(tr(m)),
  message: (m: string) => base.message(tr(m)),
}
