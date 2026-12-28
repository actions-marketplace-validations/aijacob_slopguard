import { malformed, request, unexpected } from '../http.js';
import { npmRegistryPath } from '../names.js';

export const REGISTRY = 'https://registry.npmjs.org';
export const DOWNLOADS = 'https://api.npmjs.org/downloads/point/last-week';
const INSTALL_SCRIPTS = ['preinstall', 'install', 'postinstall'];
// Fetching the full packument (for the first-publish date) can be several MB
// for very popular packages, and those are not the ones that are days old.
const AGE_LOOKUP_MAX_WEEKLY = 50000;

export async function lookup(name, opts = {}) {
  const path = npmRegistryPath(name);
  const latestUrl = `${REGISTRY}/${path}/latest`;
  const [latestRes, downloads] = await Promise.all([
    request(latestUrl, opts),
    weeklyDownloads(name, opts).catch(() => null),
  ]);

  if (latestRes.notFound) {
    // A package can exist without a "latest" dist-tag; confirm with the
    // abbreviated document before calling it missing.
    const docUrl = `${REGISTRY}/${path}`;
    const doc = await request(docUrl, { ...opts, headers: { Accept: 'application/vnd.npm.install-v1+json' } });
    if (doc.notFound) return { ecosystem: 'npm', name, exists: false };
    if (!doc.ok) throw unexpected(doc, docUrl);
    const body = doc.json();
    const versions = Object.keys(body.versions || {});
    if (!versions.length) return { ecosystem: 'npm', name, exists: false };
    return { ecosystem: 'npm', name, exists: true, weeklyDownloads: downloads, firstPublished: null };
  }
  if (!latestRes.ok) throw unexpected(latestRes, latestUrl);
  const latest = latestRes.json();
  if (!latest || typeof latest !== 'object' || !latest.version) {
    throw malformed(latestUrl, 'latest document');
  }

  let firstPublished = null;
  let latestPublished = null;
  if (downloads === null || downloads < AGE_LOOKUP_MAX_WEEKLY) {
    const time = await publishTimes(name, opts).catch(() => null);
    firstPublished = (time && time.created) || null;
    latestPublished = (time && time[latest.version]) || null;
  } else {
    // For popular packages, the ones worth hijacking, the age of the newest
    // tarball says when it was published without the multi-megabyte document.
    latestPublished = await tarballDate(latest, opts).catch(() => null);
  }

  const scripts = {};
  for (const key of INSTALL_SCRIPTS) {
    if (latest.scripts && typeof latest.scripts[key] === 'string') scripts[key] = latest.scripts[key];
  }
  // npm runs "node-gyp rebuild" on its own when a package ships binding.gyp
  // and declares no install script; the registry exposes that as gypfile.
  if (latest.gypfile && !scripts.install && !scripts.preinstall) scripts.install = 'node-gyp rebuild (implicit, package has binding.gyp)';

  const securityHolding =
    /-security$/.test(latest.version) || /security holding package/i.test(String(latest.description || ''));

  return {
    ecosystem: 'npm',
    name,
    exists: true,
    latestVersion: latest.version,
    weeklyDownloads: downloads,
    firstPublished,
    latestPublished,
    deprecated: typeof latest.deprecated === 'string' && latest.deprecated ? latest.deprecated : null,
    installScripts: Object.keys(scripts).length ? scripts : null,
    securityHolding,
  };
}

export async function weeklyDownloads(name, opts = {}) {
  const url = `${DOWNLOADS}/${name}`;
  const res = await request(url, opts);
  // 404 here can also mean "too new to be counted yet", so it is unknown, not 0.
  if (res.notFound) return null;
  if (!res.ok) throw unexpected(res, url);
  const body = res.json();
  return typeof body.downloads === 'number' ? body.downloads : null;
}

// { created, "1.0.0": iso, ... } from the full package document, or null.
export async function publishTimes(name, opts = {}) {
  const url = `${REGISTRY}/${npmRegistryPath(name)}`;
  const res = await request(url, opts);
  if (!res.ok) return null;
  const { time } = res.json();
  return time && typeof time === 'object' ? time : null;
}

async function tarballDate(latest, opts) {
  const url = latest.dist && latest.dist.tarball;
  if (typeof url !== 'string' || !url.startsWith(`${REGISTRY}/`)) return null;
  const res = await request(url, { ...opts, method: 'HEAD' });
  const at = res.ok ? Date.parse(res.header('last-modified') || '') : NaN;
  return Number.isFinite(at) ? new Date(at).toISOString() : null;
}
