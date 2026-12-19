import { describe, expect, it } from 'vitest';

import { defaultLocale, dictionaries, translate, translatePlural } from './i18n';

const PLURAL = /\.(zero|one|two|few|many|other)$/;
const base = (key: string) => key.replace(PLURAL, '');
const placeholders = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

describe('dictionaries', () => {
  it('have the same keys in Russian and English', () => {
    const ru = new Set(Object.keys(dictionaries.ru).map(base));
    const en = new Set(Object.keys(dictionaries.en).map(base));
    expect([...ru].filter((k) => !en.has(k))).toEqual([]);
    expect([...en].filter((k) => !ru.has(k))).toEqual([]);
  });

  it('use the same placeholders in both languages', () => {
    for (const [key, text] of Object.entries(dictionaries.en)) {
      const ruText = dictionaries.ru[key] ?? dictionaries.ru[`${base(key)}.many`] ?? dictionaries.ru[`${base(key)}.few`];
      expect(ruText, key).toBeDefined();
      expect(placeholders(ruText!), key).toEqual(placeholders(text));
    }
  });

  it('pick Russian plural forms', () => {
    expect(translatePlural('ru', 'consent.probes_title', 1)).toBe('1 проверка от сервера');
    expect(translatePlural('ru', 'consent.probes_title', 3)).toBe('3 проверки от сервера');
    expect(translatePlural('ru', 'consent.probes_title', 12)).toBe('12 проверок от сервера');
    expect(translatePlural('en', 'consent.probes_title', 1)).toBe('1 check from the server');
    expect(translatePlural('en', 'consent.probes_title', 12)).toBe('12 checks from the server');
  });

  it('fill placeholders and choose the language from Windows', () => {
    expect(translate('ru', 'top.left', { time: '52 мин' })).toBe('Сессия ещё 52 мин');
    expect(defaultLocale('ru-RU')).toBe('ru');
    expect(defaultLocale('uk')).toBe('ru');
    expect(defaultLocale('en-US')).toBe('en');
    expect(defaultLocale(undefined)).toBe('en');
  });
});
