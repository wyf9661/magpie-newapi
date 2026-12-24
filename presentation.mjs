import { readFileSync } from 'node:fs';
import { siteBase } from './core.mjs';

// One embedded image for the package and every site; no favicon requests.
export const NEWAPI_ICON = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')).magpie.icon;

export function siteLabel(site) {
  const url = new URL(siteBase(site));
  const host = url.host + (url.pathname === '/' ? '' : url.pathname);
  const name = accountText(site.name, 120);
  return name ? `${name} · ${host}` : host;
}

export function accountText(value, max = 200) {
  return typeof value === 'string'
    ? value.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max)
    : '';
}

export function accountLabel(site) {
  const user = accountText(site.username);
  const email = accountText(site.email);
  const login = user || email;
  const host = new URL(siteBase(site)).host;
  return login || `${String(site.userId ?? '').trim()} · ${host}`;
}
