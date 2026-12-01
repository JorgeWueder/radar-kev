import { act, render, screen } from '@testing-library/react'

import { setLang, translate } from './i18n'

describe('traducción al dibujar', () => {
  afterEach(() => act(() => setLang('es')))

  it('traduce textos y propiedades visibles sin cambiar el valor de las opciones', () => {
    act(() => setLang('en'))
    render(
      <select aria-label="Entorno">
        <option>Producción</option>
        <option value="x">Desarrollo</option>
      </select>,
    )
    const production = screen.getByRole('option', { name: 'Production' }) as HTMLOptionElement
    expect(production.value).toBe('Producción')
    expect((screen.getByRole('option', { name: 'Development' }) as HTMLOptionElement).value).toBe('x')
    expect(screen.getByLabelText('Environment')).toBeTruthy()
  })

  it('en español no toca nada', () => {
    render(<p title="Entorno">Producción</p>)
    expect(screen.getByTitle('Entorno').textContent).toBe('Producción')
  })

  it('completa textos con cifras y conserva los espacios', () => {
    expect(translate('vence en 5 días', 'en')).toBe('due in 5 days')
    expect(translate(' filas.', 'en')).toBe(' rows.')
  })
})
