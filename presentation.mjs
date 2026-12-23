import { readFileSync } from 'node:fs';
import { siteBase } from './core.mjs';

// One embedded image for the package and every site; no favicon requests.
export const NEWAPI_ICON = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')).magpie.icon;

export function siteLabel(site) {
  const url = new URL(siteBase(site));
  const host = url.host + (url.pathname === '/' ? '' : url.pathname);
  const name = typeof site.name === 'string' ? site.name.trim() : '';
  return name ? `${name} · ${host}` : host;
}

export function accountLabel(site) {
  const user = typeof site.username === 'string' ? site.username.trim() : '';
  const email = typeof site.email === 'string' ? site.email.trim() : '';
  const login = user || email || String(site.userId ?? '').trim();
  const host = new URL(siteBase(site)).host;
  return login ? `${login} · ${host}` : host;
}
