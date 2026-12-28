#!/usr/bin/env node
// 单站运维入口：容器内直接跑，不经过调度器，也不碰 key / 路由 / provider 开关。
//   magpie-bun manager.mjs status
//   magpie-bun manager.mjs checkin bitwiseplus
//   magpie-bun manager.mjs checkin --all
//   magpie-bun manager.mjs refresh --all
//   magpie-bun manager.mjs history 20
import { readFile } from "node:fs/promises";
import { __test } from "./index.mjs";
import { manifest, manualOnly } from "./accounts.mjs";

const dir = process.env.MAGPIE_CONFIG_DIR || `${process.env.HOME ?? "/root"}/.config/magpie`;
const paths = __test.pathsOf(dir);
const read = async (p, fb) => {
  try { return JSON.parse(await readFile(p, "utf8")); } catch { return fb; }
};
const out = (x) => console.log(JSON.stringify(x, null, 2));
const money = (usd) => (typeof usd === "number" ? Math.round(usd * 100) / 100 : null);

async function status() {
  const cfg = await read(paths.accounts, { accounts: [] });
  const state = await read(paths.state, { accounts: {} });
  const history = await read(paths.history, { records: [] });
  const today = new Intl.DateTimeFormat("en-CA", {
    timeZone: cfg.schedule?.timeZone || "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit",
  }).format(new Date());
  const sites = (cfg.accounts ?? []).map((a) => {
    const e = state.accounts?.[a.providerId] ?? {};
    const c = e.checkin ?? {};
    const siteToday = __test.accountDay(a, cfg);
    const fresh = e.checkinAttempts?.date === siteToday;
    const quotaPerUsd = Number.isFinite(a.quotaPerUsd) && a.quotaPerUsd > 0 ? a.quotaPerUsd : 500000;
    return {
      providerId: a.providerId,
      name: a.name,
      enabled: a.enabled !== false,
      checkinEnabled: !manualOnly(a),
      checkinTime: a.checkinTime ?? null,
      tempQuota: a.tempQuota === true,
      date: siteToday,
      today: manualOnly(a) ? "manual" : fresh ? (c.outcome ?? "pending") : "pending",
      code: fresh ? (c.code ?? null) : null,
      message: fresh ? (c.message ?? null) : null,
      reward: fresh && typeof c.rewardQuota === "number" ? money(c.rewardQuota / quotaPerUsd) : null,
      checkedAt: c.at ?? null,
      attempts: fresh ? (e.checkinAttempts?.n ?? 0) : 0,
      manualAttempts: e.manualAttempts?.date === siteToday ? (e.manualAttempts.n ?? 0) : 0,
      balance: typeof e.balance?.balance === "number" ? e.balance.balance : null,
      balanceError: e.balance?.error ?? null,
    };
  });
  for (const a of cfg.directSites ?? []) {
    const siteToday = __test.accountDay(a, cfg);
    sites.push({
      providerId: a.providerId,
      name: a.name,
      enabled: a.enabled !== false,
      direct: true,
      checkinEnabled: false,
      checkinTime: null,
      tempQuota: false,
      date: siteToday,
      today: "inactive",
      code: "direct",
      message: "API Key 直连不参与签到",
      reward: null,
      checkedAt: null,
      attempts: 0,
      manualAttempts: 0,
      balance: null,
      balanceError: null,
    });
  }
  return {
    now: new Date().toISOString(),
    today,
    timeZone: cfg.schedule?.timeZone || "Asia/Shanghai",
    schedule: cfg.schedule?.time ?? "00:05",
    dryRun: cfg.dryRun === true,
    enabled: cfg.enabled !== false,
    solver: {
      enabled: cfg.solver?.enabled === true,
      configured: Boolean(cfg.solver?.baseUrl),
      timeoutSeconds: cfg.solver?.timeoutSeconds ?? null,
    },
    lastRunAt: state.lastRunAt ?? null,
    lastRunReason: state.lastRunReason ?? null,
    summary: {
      sites: sites.filter((s) => s.enabled).length,
      done: sites.filter((s) => s.enabled && ["success", "already", "inactive"].includes(s.today)).length,
      waiting: sites.filter((s) => s.enabled && (s.today === "waiting" || s.code === "verify-pending")).length,
      failed: sites.filter((s) => s.enabled && (s.today === "error" || s.today === "captcha")).length,
      reward: Math.round(sites.filter((s) => s.enabled).reduce((n, s) => n + (s.reward ?? 0), 0) * 100) / 100,
    },
    sites,
    recent: (history.records ?? []).slice(-5).reverse(),
  };
}

// 显式目标：要么给一个站，要么 --all；裸跑不能悄悄对全部站动手。
async function targets(arg, cmd) {
  const cfg = await read(paths.accounts, { accounts: [] });
  const accounts = cfg.accounts ?? [];
  const directSites = cfg.directSites ?? [];
  const ids = [...accounts.map((a) => a.providerId), ...directSites.map((a) => a.providerId)];
  if (!arg) {
    console.error(`usage: manager.mjs ${cmd} <providerId|--all>`);
    process.exit(2);
  }
  if (arg !== "--all") {
    if (!ids.includes(arg)) {
      console.error(`no such site: ${arg}\nconfigured: ${ids.join(", ")}`);
      process.exit(2);
    }
    return [arg];
  }
  return [...accounts, ...directSites].filter((a) => a.enabled !== false).map((a) => a.providerId);
}

const [cmd = "status", arg] = process.argv.slice(2);
if (cmd === "manifest") out(manifest(await __test.readJson(paths.accounts, null)));
else if (cmd === "status") out(await status());
else if (cmd === "history") {
  const h = await read(paths.history, { records: [] });
  out((h.records ?? []).slice(-Number(arg) || -20).reverse());
} else if (cmd === "checkin") {
  const ids = await targets(arg, cmd);
  const results = [];
  for (const id of ids) results.push(await __test.manualCheckin(paths, id));
  out(results);
} else if (cmd === "refresh") {
  const ids = await targets(arg, cmd);
  const results = [];
  for (const id of ids) results.push(await __test.refreshOne(paths, id));
  out(results);
} else {
  console.error("usage: manager.mjs manifest | status | checkin <id>|--all | refresh <id>|--all | history [n]");
  process.exit(2);
}
