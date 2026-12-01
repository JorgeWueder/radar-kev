import { translate } from './i18n'

describe('bilingüe', () => {
  it('traduce al inglés y deja el español como respaldo', () => {
    expect(translate('Bitácora', 'en')).toBe('Audit log')
    expect(translate('Bitácora', 'es')).toBe('Bitácora')
    expect(translate('Texto sin traducir', 'en')).toBe('Texto sin traducir')
  })
})
