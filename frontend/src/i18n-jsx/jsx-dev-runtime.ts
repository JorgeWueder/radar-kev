import type { ElementType, Key } from 'react'
import * as runtime from 'react/jsx-dev-runtime'

import { translateProps } from './translate-props'

export { Fragment } from 'react/jsx-dev-runtime'
export type { JSX } from 'react/jsx-dev-runtime'

export const jsxDEV = (type: ElementType, props: unknown, key: Key | undefined, isStatic: boolean, source?: unknown, self?: unknown) =>
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- firma interna de React
  (runtime.jsxDEV as any)(type, translateProps(type, props), key, isStatic, source, self)
