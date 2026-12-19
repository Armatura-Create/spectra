import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';

import en from './i18n/en.json';
import ru from './i18n/ru.json';

export type Locale = 'ru' | 'en';
type Dictionary = Record<string, string>;
const dictionaries: Record<Locale, Dictionary> = { ru, en };
export const LOCALES: Locale[] = ['ru', 'en'];

/** Russian for Russian, Ukrainian, Belarusian and Kazakh Windows; English otherwise. */
export function defaultLocale(language: string | undefined): Locale {
  return /^(ru|uk|be|kk)\b/i.test(language ?? '') ? 'ru' : 'en';
}

type Params = Record<string, string | number>;

function fill(text: string, params?: Params): string {
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (whole, name: string) =>
    name in params ? String(params[name]) : whole,
  );
}

export function translate(locale: Locale, key: string, params?: Params): string {
  const text = dictionaries[locale][key] ?? dictionaries.en[key] ?? key;
  return fill(text, params);
}

/** Plural form of `key` for `count` (`key.one`, `key.few`, …), with `{count}`. */
export function translatePlural(locale: Locale, key: string, count: number, params?: Params): string {
  const rule = new Intl.PluralRules(locale).select(count);
  const dict = dictionaries[locale];
  const text = dict[`${key}.${rule}`] ?? dict[`${key}.other`] ?? key;
  return fill(text, { count, ...params });
}

interface I18n {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: (key: string, params?: Params) => string;
  tp: (key: string, count: number, params?: Params) => string;
}

const I18nContext = createContext<I18n | null>(null);

export function I18nProvider({ initial, children }: { initial: Locale; children: ReactNode }) {
  const [locale, setLocale] = useState<Locale>(initial);
  const t = useCallback((key: string, params?: Params) => translate(locale, key, params), [locale]);
  const tp = useCallback(
    (key: string, count: number, params?: Params) => translatePlural(locale, key, count, params),
    [locale],
  );
  const value = useMemo(() => ({ locale, setLocale, t, tp }), [locale, t, tp]);
  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18n {
  const value = useContext(I18nContext);
  if (!value) throw new Error('useI18n outside I18nProvider');
  return value;
}

export { dictionaries };
