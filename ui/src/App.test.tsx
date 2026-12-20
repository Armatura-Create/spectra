import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { App } from './App';
import { samples, sentView } from './demo';
import { I18nProvider, type Locale } from './i18n';
import type { Backend } from './ipc';
import { fakeMedia, type FakeMedia } from './media/fakes';
import { PRIVACY_URL } from './components/PrivacyNote';
import { RELEASES_URL } from './screens/ErrorScreen';
import type { Model } from './types';

afterEach(cleanup);

function backend(model: Model): Backend & { push: (m: Model) => void; confirmEnd: () => void } {
  const listeners: ((m: Model) => void)[] = [];
  let confirm = () => undefined as void;
  return {
    model: vi.fn(async () => model),
    onModel: vi.fn(async (handler: (m: Model) => void) => {
      listeners.push(handler);
      return () => undefined;
    }),
    onConfirmEnd: vi.fn(async (handler: () => void) => {
      confirm = handler;
      return () => undefined;
    }),
    submitLink: vi.fn(async () => undefined),
    consent: vi.fn(async () => undefined),
    endCheck: vi.fn(async () => undefined),
    sendChat: vi.fn(async () => undefined),
    sentView: vi.fn(async () => sentView),
    close: vi.fn(async () => undefined),
    retry: vi.fn(async () => undefined),
    mediaNegotiate: vi.fn(async () => 'v=0\r\n'),
    mediaStatus: vi.fn(async () => undefined),
    push: (m: Model) => listeners.forEach((l) => l(m)),
    confirmEnd: () => confirm(),
  };
}

async function show(name: string, locale: Locale = 'ru', patch: Partial<Model> = {}, media: FakeMedia = fakeMedia()) {
  const b = backend({ ...samples[name]!, ...patch } as Model);
  render(
    <I18nProvider initial={locale}>
      <App backend={b} platform={media.platform} />
    </I18nProvider>,
  );
  await waitFor(() => expect(b.model).toHaveBeenCalled());
  return b;
}

describe('entry', () => {
  it('offers the clipboard link and checks typed input', async () => {
    const b = await show('entry');
    const link = samples.entry!.phase === 'entry' ? samples.entry!.clipboard_link! : '';
    expect(await screen.findByText(link)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Использовать' }));
    expect(b.submitLink).toHaveBeenCalledWith(link);
    const continueButton = screen.getByRole('button', { name: 'Продолжить' }) as HTMLButtonElement;
    expect(continueButton.disabled).toBe(true);
  });

  it('explains an invalid link', async () => {
    await show('entry', 'ru', { invalid: true } as Partial<Model>);
    expect((await screen.findByRole('alert')).textContent).toContain('spectra_session=');
  });
});

describe('consent', () => {
  it('lists everything the player agrees to and answers', async () => {
    const b = await show('consent');
    expect(await screen.findByTestId('domain')).toHaveProperty('textContent', 'checks.example-league.org');
    expect(screen.getAllByText('сообщено сервером')).toHaveLength(2);
    expect(screen.getByText('12 проверок от сервера')).toBeTruthy();
    expect(screen.getByText('Сервер записывает трансляцию')).toBeTruthy();
    expect(screen.getByText('за 30 дней')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Согласен, начать проверку' }));
    expect(b.consent).toHaveBeenCalledWith(true);
    fireEvent.click(screen.getByRole('button', { name: 'Отказаться' }));
    expect(b.consent).toHaveBeenCalledWith(false);
  });

  it('says where the data goes before consent and lets the policy address be copied', async () => {
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const b = await show('consent');
    const note = await screen.findByRole('region', { name: 'Ваши данные' });
    expect(note.textContent).toContain('Авторы SPECTRA ничего не получают');
    expect(within(note).getByTestId('privacy-url').textContent).toBe(PRIVACY_URL);
    expect(PRIVACY_URL).toBe('https://github.com/Armatura-Create/spectra/blob/main/PRIVACY.md');
    // Text and a copy button only: the elevated window opens no browser.
    expect(within(note).queryByRole('link')).toBeNull();
    const copy = within(note).getByRole('button', { name: 'Скопировать адрес' });
    copy.focus();
    expect(document.activeElement).toBe(copy);
    fireEvent.click(copy);
    expect(writeText).toHaveBeenCalledWith(PRIVACY_URL);
    expect(await within(note).findByRole('button', { name: 'Адрес скопирован' })).toBeTruthy();
    // Copying is not an answer: consent is still only the two buttons.
    expect(b.consent).not.toHaveBeenCalled();
  });

  it('shows punycode for an internationalized domain', async () => {
    await show('consent-idn');
    expect((await screen.findByTestId('domain')).textContent).toBe('проверка.лига-кс.рф');
    expect(screen.getByText('xn--80adjurfhd.xn----7sbitnb1c.xn--p1ai')).toBeTruthy();
  });

  it('warns about mixed alphabets, marks the odd letter, defaults to declining', async () => {
    await show('consent-mixed');
    expect((await screen.findByRole('alert')).textContent).toContain('Адрес похож на подделку');
    const marked = screen.getByTestId('domain').querySelectorAll('mark');
    expect([...marked].map((m) => m.textContent)).toEqual(['е']);
    const decline = screen.getByRole('button', { name: 'Отказаться' });
    expect(decline.className).toContain('btn-primary');
    expect(document.activeElement).toBe(decline);
    expect(screen.getByRole('button', { name: 'Всё равно согласиться' })).toBeTruthy();
  });

  it('reads in English', async () => {
    await show('consent', 'en');
    expect(await screen.findByText('12 checks from the server')).toBeTruthy();
    expect(screen.getByRole('region', { name: 'Your data' }).textContent).toContain('The authors of SPECTRA receive nothing');
    fireEvent.click(screen.getByRole('button', { name: 'RU' }));
    expect(await screen.findByText('12 проверок от сервера')).toBeTruthy();
  });
});

describe('scanning', () => {
  it('shows stages and progress, no findings', async () => {
    await show('scanning');
    const bar = await screen.findByRole('progressbar');
    expect(bar.getAttribute('aria-valuenow')).toBe('56');
    expect(screen.getByText('Этап 5 из 9 · История')).toBeTruthy();
    expect(screen.getByText('журналы событий…')).toBeTruthy();
    expect(screen.queryByText(/finding|находк/i)).toBeNull();
  });

  it('renders admin messages as text only', async () => {
    const b = await show('scanning');
    const hostile = '<img src=x onerror=alert(1)> https://evil.example';
    act(() =>
      b.push({
        ...samples.scanning!,
        chat: [{ kind: 'admin', text: hostile, at: '2026-12-19T15:42:00Z' }],
      } as Model),
    );
    expect(await screen.findByText(hostile)).toBeTruthy();
    expect(document.querySelector('img')).toBeNull();
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('asks before ending, from the button and from the window close', async () => {
    const b = await show('scanning');
    fireEvent.click(await screen.findByRole('button', { name: 'Завершить проверку' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('на этапе «История»');
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: 'Продолжить проверку' }));
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(b.endCheck).not.toHaveBeenCalled();

    act(() => b.confirmEnd());
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Завершить' }));
    expect(b.endCheck).toHaveBeenCalledTimes(1);
  });

  it('sends chat messages', async () => {
    const b = await show('scanning');
    fireEvent.change(await screen.findByPlaceholderText('Сообщение админу'), { target: { value: 'ок' } });
    fireEvent.click(screen.getByRole('button', { name: 'Отправить' }));
    await waitFor(() => expect(b.sendChat).toHaveBeenCalledWith('ок'));
  });
});

describe('sent', () => {
  it('shows every server probe with its path and answer', async () => {
    await show('sent');
    expect(await screen.findByText('%APPDATA%\\ExampleLoader\\loader.dat')).toBeTruthy();
    expect(screen.getByText('HKCU\\Software\\ExampleLoader · InstallPath')).toBeTruthy();
    expect(screen.getByText('не проверялось: имя устройства')).toBeTruthy();
    expect(screen.getByText(/есть · подпись действительна/)).toBeTruthy();
    expect(screen.getByRole('status').textContent).toContain('Сессия закончится через 4:52');
  });

  it('lists findings without assessments', async () => {
    await show('sent');
    fireEvent.click(await screen.findByRole('button', { name: /Находки/ }));
    expect(screen.getByText('Kernel driver in a user or temporary folder')).toBeTruthy();
    expect(screen.queryByText(/severity|high|critical/i)).toBeNull();
  });
});

describe('end and errors', () => {
  it('closes by itself and on request', async () => {
    const b = await show('ended');
    expect(await screen.findByText('Окно закроется через 5 с')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Закрыть сейчас' }));
    expect(b.close).toHaveBeenCalled();
  });

  it('points to our own releases page, never a backend link', async () => {
    await show('error-incompatible');
    expect(await screen.findByText(RELEASES_URL)).toBeTruthy();
    expect(RELEASES_URL.startsWith('https://github.com/Armatura-Create/spectra/')).toBe(true);
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('retries after a network error', async () => {
    const b = await show('error-network');
    fireEvent.click(await screen.findByRole('button', { name: 'Повторить' }));
    expect(b.retry).toHaveBeenCalled();
  });
});

describe('live media (P8)', () => {
  it('sets up the call while the scan runs, then shows the call panel', async () => {
    const media = fakeMedia();
    await show('live-setup', 'ru', {}, media);
    expect(await screen.findByRole('heading', { name: 'Подключение к админу' })).toBeTruthy();
    expect(screen.getByRole('radio', { name: /Голосом/ })).toHaveProperty('checked', true);
    expect(screen.getByRole('meter', { name: 'Уровень микрофона' })).toBeTruthy();
    expect(screen.getByText(/Проверка системы идёт параллельно · этап 3 из 9/)).toBeTruthy();
    expect(screen.getByText('Админ ещё не подключился')).toBeTruthy();
    expect(screen.getByText('Экран пока не показан')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Показать экран' }));
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Подключение к админу' })).toBeNull());
    // Back to the usual scan screen; the panel says which monitor is shown.
    expect(screen.getByRole('heading', { name: 'Проверяем систему' })).toBeTruthy();
    expect(screen.getByText('Показан монитор 1 из 2')).toBeTruthy();
  });

  it('explains a window chosen instead of a screen', async () => {
    const media = fakeMedia();
    media.nextPick = 'window';
    await show('live-setup', 'ru', {}, media);
    fireEvent.click(await screen.findByRole('button', { name: 'Показать экран' }));
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(screen.getByText(/Это окно программы, а нужен весь экран/)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Выбрать снова' })).toBeTruthy();
  });

  it('the microphone button mutes and says so', async () => {
    await show('live');
    fireEvent.click(await screen.findByRole('button', { name: 'Показать экран' }));
    const mic = await screen.findByRole('button', { name: 'Микрофон' });
    expect(mic.getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(mic);
    expect((await screen.findByRole('button', { name: 'Микрофон выкл' })).getAttribute('aria-pressed')).toBe('false');
    expect(screen.getByText('Запись')).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Отчёт отправлен · админ на связи' })).toBeTruthy();
  });

  it("shows the admin's monitor request until a new screen or Hide", async () => {
    await show('live-switch');
    fireEvent.click(await screen.findByRole('button', { name: 'Показать экран' }));
    expect(await screen.findByRole('heading', { name: 'Админ просит показать монитор 2' })).toBeTruthy();
    expect(screen.getByText(/Сейчас показан монитор 1 из 2/)).toBeTruthy();
    expect(screen.getByText('15:52 · админ попросил показать монитор 2', { exact: false })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Скрыть' }));
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Админ просит показать монитор 2' })).toBeNull());
  });

  it('shows the in-game code and the result without detail', async () => {
    const b = await show('live-challenge');
    expect(await screen.findByText('K7F2QX')).toBeTruthy();
    expect(screen.getByText('Ждём, когда админ увидит код в игре.')).toBeTruthy();
    act(() => b.push({ ...samples['live-challenge']!, identity: 'confirmed' } as Model));
    expect(await screen.findByText('Привязка подтверждена')).toBeTruthy();
    act(() => b.push({ ...samples['live-challenge']!, identity: 'mismatch' } as Model));
    expect(await screen.findByText('Не удалось подтвердить')).toBeTruthy();
  });
});
