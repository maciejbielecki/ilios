// Theme handling: 'system' (default) | 'light' | 'dark', persisted in
// localStorage and applied as `data-theme` on <html>.

import { useEffect, useState, useSyncExternalStore } from 'react';

export type ThemePref = 'system' | 'light' | 'dark';
export type ResolvedTheme = 'light' | 'dark';

const KEY = 'ilios.theme';
const listeners = new Set<() => void>();

export function getThemePref(): ThemePref {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system';
  }
}

function systemDark(): boolean {
  return typeof window !== 'undefined' && !!window.matchMedia?.('(prefers-color-scheme: dark)').matches;
}

export function resolveTheme(pref: ThemePref, sysDark = systemDark()): ResolvedTheme {
  if (pref === 'system') return sysDark ? 'dark' : 'light';
  return pref;
}

export function applyTheme(pref: ThemePref = getThemePref()): void {
  const resolved = resolveTheme(pref);
  document.documentElement.dataset.theme = resolved;
  document.documentElement.style.colorScheme = resolved;
}

export function setThemePref(pref: ThemePref): void {
  try {
    if (pref === 'system') localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, pref);
  } catch {
    // storage unavailable: theme still applies for this page view
  }
  applyTheme(pref);
  listeners.forEach((l) => l());
}

/** Initialise once at startup and follow OS changes while on 'system'. */
export function initTheme(): void {
  applyTheme();
  window.matchMedia?.('(prefers-color-scheme: dark)').addEventListener?.('change', () => {
    if (getThemePref() === 'system') {
      applyTheme('system');
      listeners.forEach((l) => l());
    }
  });
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
}

export function useThemePref(): [ThemePref, (p: ThemePref) => void] {
  const pref = useSyncExternalStore(subscribe, getThemePref, () => 'system' as ThemePref);
  return [pref, setThemePref];
}

export function useResolvedTheme(): ResolvedTheme {
  const [pref] = useThemePref();
  const [sys, setSys] = useState(systemDark());
  useEffect(() => {
    const mq = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!mq) return;
    const h = () => setSys(mq.matches);
    mq.addEventListener?.('change', h);
    return () => mq.removeEventListener?.('change', h);
  }, []);
  return resolveTheme(pref, sys);
}

// ---------------------------------------------------------------------------
// Chart colours (validated categorical palette; fixed slot order, never cycled)
// ---------------------------------------------------------------------------

export const SERIES: Record<ResolvedTheme, string[]> = {
  light: ['#257de0', '#f47230', '#00b894', '#f2a600', '#ee7fac', '#008a17', '#6a4ce2', '#ec4647'],
  dark: ['#338ced', '#e76624', '#00a888', '#d28e05', '#e24d8b', '#0aac23', '#9887ef', '#eb6263'],
};
export const OTHER_COLOR: Record<ResolvedTheme, string> = { light: '#9aa3ad', dark: '#5d6773' };

/** Severity colours for charts (match the severity badge tokens). */
export const SEVERITY_COLORS: Record<ResolvedTheme, Record<string, string>> = {
  light: { info: '#7b8794', low: '#2f8f83', medium: '#c99a06', high: '#e0661b', critical: '#d0263b' },
  dark: { info: '#7d8a99', low: '#3fb3a3', medium: '#e3b72e', high: '#f08440', critical: '#ff4d5e' },
};

export const OS_COLORS: Record<ResolvedTheme, Record<string, string>> = {
  light: { windows: '#257de0', linux: '#f2a600' },
  dark: { windows: '#338ced', linux: '#d28e05' },
};

export const CHART_INK: Record<ResolvedTheme, { grid: string; axis: string; text: string; surface: string }> = {
  light: { grid: '#e6e9ed', axis: '#8a94a0', text: '#4b5561', surface: '#ffffff' },
  dark: { grid: '#222c38', axis: '#5d6977', text: '#9aa6b4', surface: '#121820' },
};
