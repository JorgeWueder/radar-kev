// React usa `createElement` de aquí cuando un `key` va después de un spread.
import { createElement as base, type ElementType, type ReactNode } from 'react'

import { translateProps } from './translate-props'

export const createElement = (type: ElementType, props: Record<string, unknown> | null, ...children: ReactNode[]) =>
  base(type, translateProps(type, props), ...(translateProps(type, { children }).children as ReactNode[]))
