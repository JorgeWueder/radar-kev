import type { ElementType, Key } from 'react'
import * as runtime from 'react/jsx-runtime'

import { translateProps } from './translate-props'

export { Fragment } from 'react/jsx-runtime'
export type { JSX } from 'react/jsx-runtime'

export const jsx = (type: ElementType, props: unknown, key?: Key) => runtime.jsx(type, translateProps(type, props), key)
export const jsxs = (type: ElementType, props: unknown, key?: Key) => runtime.jsxs(type, translateProps(type, props), key)
