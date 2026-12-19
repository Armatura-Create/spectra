import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { App } from './App';
import { samples, sentView } from './demo';
import { I18nProvider, type Locale } from './i18n';
import type { Backend } from './ipc';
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
    push: (m: Model) => listeners.forEach((l) => l(m)),
    confirmEnd: () => confirm(),
  };
}

async function show(name: string, locale: Locale = 'ru', patch: Partial<Model> = {}) {
  const b = backend({ ...samples[name]!, ...patch } as Model);
  render(
    <I18nProvider initial={locale}>
      <App backend={b} />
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
