import { readFileSync } from 'node:fs';
import { siteBase } from './core.mjs';

// One embedded image for the package and every site; no favicon requests.
export const NEWAPI_ICON = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')).magpie.icon;

export function siteLabel(site) {
  const url = new URL(siteBase(site));
  const address = url.host + (url.pathname === '/' ? '' : url.pathname);
  return site.name && site.name !== address ? `${site.name} · ${address}` : address;
}
