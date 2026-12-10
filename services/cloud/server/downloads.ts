import crypto from 'node:crypto';
import fs from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';
import { timingSafeEqualStrings } from '../src/crypto.js';

/**
 * Release downloads on the Node origin, so every cloud entry (direct,
 * Cloudflare, forwarder) serves the installers the same way it serves the API.
 *
 *   GET  /downloads/                                  plain download page
 *   GET  /downloads/<platform>/latest.json            what the page lists
 *   GET  /downloads/<platform>/<version>-<build>/<f>  a file
 *   PUT  /api/v1/ops/downloads/<platform>/<version>-<build>/<f>?offset=N   one piece
 *   POST /api/v1/ops/downloads/<platform>/<version>-<build>/<f>?size=&sha256=  commit
 *   PUT  /api/v1/ops/downloads/<platform>/latest      {version, build, files}
 *
 * Uploads arrive in pieces of at most UPLOAD_PIECE_BYTES so they fit the
 * request limits every hop already has. A committed file never changes:
 * the same bytes again are a no-op, different bytes are refused.
 */

export const UPLOAD_PIECE_BYTES = 8 * 1024 * 1024;
const MAX_FILE_BYTES = 1024 * 1024 * 1024;
const PLATFORMS = ['macos', 'windows'] as const;
type Platform = (typeof PLATFORMS)[number];
const RELEASE_RE = /^[0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]{0,17}$/;
const FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

export interface DownloadsOptions {
  dir: string;
  opsToken: string;
  /** https base URLs of every entry, shown on the page as alternatives. */
  entries: string[];
}

interface LatestFile {
  name: string;
  size: number;
  sha256: string;
}

interface Latest {
  platform: Platform;
  version: string;
  build: number;
  files: LatestFile[];
  published_at: string;
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'private, no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(body));
}

function isPlatform(p: string | undefined): p is Platform {
  return (PLATFORMS as readonly string[]).includes(p ?? '');
}

function fileName(name: string | undefined): string {
  if (!name || !FILE_RE.test(name) || name.includes('..')) {
    throw new HttpError(400, 'INVALID_FILE_NAME', 'File name must be letters, digits, ".", "_" or "-"');
  }
  return name;
}

function contentType(name: string): string {
  if (name.endsWith('.dmg')) return 'application/x-apple-diskimage';
  if (name.endsWith('.zip')) return 'application/zip';
  if (name.endsWith('.exe')) return 'application/vnd.microsoft.portable-executable';
  if (name.endsWith('.json')) return 'application/json; charset=utf-8';
  if (name === 'SHA256SUMS' || name.endsWith('.txt')) return 'text/plain; charset=utf-8';
  return 'application/octet-stream';
}

async function readBody(req: IncomingMessage, max: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    total += chunk.length;
    if (total > max) {
      req.destroy();
      throw new HttpError(413, 'PAYLOAD_TOO_LARGE', `A piece may be at most ${max} bytes`);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

async function sha256Of(file: string): Promise<string> {
  const hash = crypto.createHash('sha256');
  for await (const chunk of fs.createReadStream(file)) hash.update(chunk as Buffer);
  return hash.digest('hex');
}

/** A regular file, never a symlink or directory. */
function regularFile(file: string): fs.Stats | null {
  try {
    const st = fs.lstatSync(file);
    return st.isFile() ? st : null;
  } catch {
    return null;
  }
}

function readLatest(dir: string, platform: Platform): Latest | null {
  const file = path.join(dir, platform, 'latest.json');
  if (!regularFile(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8')) as Latest;
  } catch {
    return null;
  }
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

function mib(bytes: number): string {
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function renderDownloadPage(dir: string, entries: string[]): string {
  const section = (platform: Platform, title: string, hint: string) => {
    const latest = readLatest(dir, platform);
    if (!latest) {
      return `<h2>${title}</h2>\n<p>还没有发布。Not released yet.</p>`;
    }
    const rel = `${latest.version}-${latest.build}`;
    const rows = latest.files
      .map(
        (f) =>
          `<li><a href="${escapeHtml(`${platform}/${rel}/${f.name}`)}">${escapeHtml(f.name)}</a> (${mib(f.size)})<br><code>sha256 ${escapeHtml(f.sha256)}</code></li>`,
      )
      .join('\n');
    return `<h2>${title}</h2>\n<p>${escapeHtml(latest.version)}（构建 build ${latest.build}）</p>\n<ul>\n${rows}\n</ul>\n<p class="hint">${hint}</p>`;
  };
  const mirrors = entries
    .map((e) => `<li><a href="${escapeHtml(`${e.replace(/\/+$/, '')}/downloads/`)}">${escapeHtml(e.replace(/^https:\/\//, ''))}</a></li>`)
    .join('\n');
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Segue 下载 Download</title>
<style>
body { font: 16px/1.5 -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; color: #222; }
code { font-size: 12px; color: #555; }
li code { word-break: break-all; }
li { margin: .5rem 0; }
.hint { color: #555; font-size: 14px; }
</style>
</head>
<body>
<h1>Segue 测试版下载 · Beta downloads</h1>
${section('macos', 'Mac', '打开 DMG，把 Segue 拖到“应用程序”。校验：<code>shasum -a 256 文件名</code>')}
${section('windows', 'Windows', '运行 SegueSetup，在系统弹窗里点“是”。校验：<code>certutil -hashfile 文件名 SHA256</code>')}
<h2>打不开或很慢？ Slow or blocked?</h2>
<p>换一个入口，文件完全一样。Try another entry; the files are identical.</p>
<ul>
${mirrors}
</ul>
</body>
</html>
`;
}

async function requireOps(req: IncomingMessage, token: string): Promise<void> {
  const header = req.headers.authorization ?? '';
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  if (!token || !match?.[1] || !(await timingSafeEqualStrings(match[1], token))) {
    throw new HttpError(401, 'UNAUTHORIZED', 'Missing or invalid ops bearer token');
  }
}

function serveFile(req: IncomingMessage, res: ServerResponse, file: string, name: string, immutable: boolean): void {
  const st = regularFile(file);
  if (!st) throw new HttpError(404, 'NOT_FOUND', 'No such download');
  const headers: Record<string, string | number> = {
    'Content-Type': contentType(name),
    'Content-Length': st.size,
    'Cache-Control': immutable ? 'public, max-age=31536000, immutable' : 'no-cache',
    'X-Content-Type-Options': 'nosniff',
  };
  if (/\.(dmg|zip|exe)$/.test(name)) headers['Content-Disposition'] = `attachment; filename="${name}"`;
  res.writeHead(200, headers);
  if (req.method === 'HEAD') {
    res.end();
    return;
  }
  fs.createReadStream(file).on('error', () => res.destroy()).pipe(res);
}

async function handleUpload(
  req: IncomingMessage,
  res: ServerResponse,
  opts: DownloadsOptions,
  method: string,
  parts: string[],
  query: URLSearchParams,
): Promise<void> {
  await requireOps(req, opts.opsToken);
  const [platform, release, rawName] = parts;
  if (!isPlatform(platform)) throw new HttpError(400, 'INVALID_PLATFORM', 'Platform must be macos or windows');

  if (method === 'PUT' && release === 'latest' && rawName === undefined) {
    const body = JSON.parse((await readBody(req, 64 * 1024)).toString('utf8') || '{}') as {
      version?: unknown;
      build?: unknown;
      files?: unknown;
    };
    const { version, build, files } = body;
    if (typeof version !== 'string' || !Number.isSafeInteger(build) || !Array.isArray(files) || files.length === 0) {
      throw new HttpError(400, 'INVALID_LATEST', 'Need version, build and a non-empty files list');
    }
    const rel = `${version}-${build as number}`;
    if (!RELEASE_RE.test(rel)) throw new HttpError(400, 'INVALID_LATEST', 'version must be x.y.z and build positive');
    const current = readLatest(opts.dir, platform);
    if (current && current.build > (build as number)) {
      throw new HttpError(409, 'DOWNLOAD_ROLLBACK', `The page already lists build ${current.build}`);
    }
    const listed: LatestFile[] = [];
    for (const raw of files) {
      const name = fileName(typeof raw === 'string' ? raw : undefined);
      const file = path.join(opts.dir, platform, rel, name);
      const st = regularFile(file);
      if (!st) throw new HttpError(409, 'DOWNLOAD_MISSING', `${platform}/${rel}/${name} is not uploaded`);
      listed.push({ name, size: st.size, sha256: await sha256Of(file) });
    }
    const latest: Latest = { platform, version, build: build as number, files: listed, published_at: new Date().toISOString() };
    const out = path.join(opts.dir, platform, 'latest.json');
    fs.writeFileSync(`${out}.tmp`, `${JSON.stringify(latest, null, 2)}\n`);
    fs.renameSync(`${out}.tmp`, out);
    sendJson(res, 200, latest);
    return;
  }

  if (!release || !RELEASE_RE.test(release)) {
    throw new HttpError(400, 'INVALID_RELEASE', 'Release folder must be <version>-<build>');
  }
  const name = fileName(rawName);
  if (parts.length !== 3) throw new HttpError(404, 'NOT_FOUND', 'No such upload route');
  const final = path.join(opts.dir, platform, release, name);
  const partFile = path.join(opts.dir, '.incoming', platform, release, `${name}.part`);
  fs.mkdirSync(path.dirname(partFile), { recursive: true });

  if (method === 'PUT') {
    const offset = Number(query.get('offset') ?? 'NaN');
    if (!Number.isSafeInteger(offset) || offset < 0) throw new HttpError(400, 'INVALID_OFFSET', 'offset must be a byte count');
    const have = regularFile(partFile)?.size ?? 0;
    if (offset !== 0 && offset !== have) {
      sendJson(res, 409, { error: { code: 'OFFSET_MISMATCH', message: `Upload holds ${have} bytes` }, size: have });
      return;
    }
    const piece = await readBody(req, UPLOAD_PIECE_BYTES);
    if (offset + piece.length > MAX_FILE_BYTES) throw new HttpError(413, 'PAYLOAD_TOO_LARGE', 'File is too large');
    if (offset === 0) fs.writeFileSync(partFile, piece);
    else fs.appendFileSync(partFile, piece);
    sendJson(res, 200, { size: offset + piece.length });
    return;
  }

  if (method === 'POST') {
    const size = Number(query.get('size') ?? 'NaN');
    const sha256 = query.get('sha256') ?? '';
    if (!Number.isSafeInteger(size) || !/^[0-9a-f]{64}$/.test(sha256)) {
      throw new HttpError(400, 'INVALID_COMMIT', 'Need size and a lowercase hex sha256');
    }
    const existing = regularFile(final);
    if (existing) {
      fs.rmSync(partFile, { force: true });
      if (existing.size === size && (await sha256Of(final)) === sha256) {
        sendJson(res, 200, { name, size, sha256, idempotent: true });
        return;
      }
      throw new HttpError(409, 'DOWNLOAD_EXISTS', `${platform}/${release}/${name} already holds different bytes`);
    }
    const st = regularFile(partFile);
    if (!st || st.size !== size) throw new HttpError(409, 'SIZE_MISMATCH', `Upload holds ${st?.size ?? 0} bytes, not ${size}`);
    const got = await sha256Of(partFile);
    if (got !== sha256) {
      fs.rmSync(partFile, { force: true });
      throw new HttpError(409, 'DIGEST_MISMATCH', `Upload has sha256 ${got}`);
    }
    fs.mkdirSync(path.dirname(final), { recursive: true });
    fs.renameSync(partFile, final);
    sendJson(res, 200, { name, size, sha256, idempotent: false });
    return;
  }
  throw new HttpError(405, 'METHOD_NOT_ALLOWED', `${method} is not allowed here`);
}

/** Answers download routes; returns false for every other request. */
export async function handleDownloads(
  req: IncomingMessage,
  res: ServerResponse,
  opts: DownloadsOptions,
): Promise<boolean> {
  const method = (req.method ?? 'GET').toUpperCase();
  const url = new URL(req.url ?? '/', 'http://origin');
  const p = url.pathname;
  try {
    if (p.startsWith('/api/v1/ops/downloads/')) {
      const parts = p.slice('/api/v1/ops/downloads/'.length).split('/').map(decodeURIComponent);
      await handleUpload(req, res, opts, method, parts, url.searchParams);
      return true;
    }
    const isRead = method === 'GET' || method === 'HEAD';
    if (isRead && (p === '/' || p === '/download' || p === '/downloads')) {
      res.writeHead(302, { Location: '/downloads/', 'Cache-Control': 'no-cache' });
      res.end();
      return true;
    }
    if (!p.startsWith('/downloads/')) return false;
    if (!isRead) throw new HttpError(405, 'METHOD_NOT_ALLOWED', 'Downloads are read-only');
    if (p === '/downloads/') {
      const html = renderDownloadPage(opts.dir, opts.entries);
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': Buffer.byteLength(html),
        'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(method === 'HEAD' ? undefined : html);
      return true;
    }
    const parts = p.slice('/downloads/'.length).split('/');
    if (parts.length === 2 && isPlatform(parts[0]) && parts[1] === 'latest.json') {
      serveFile(req, res, path.join(opts.dir, parts[0], 'latest.json'), 'latest.json', false);
      return true;
    }
    if (parts.length === 3 && isPlatform(parts[0]) && RELEASE_RE.test(parts[1] ?? '') && FILE_RE.test(parts[2] ?? '')) {
      const name = fileName(parts[2]);
      serveFile(req, res, path.join(opts.dir, parts[0], parts[1]!, name), name, true);
      return true;
    }
    throw new HttpError(404, 'NOT_FOUND', 'No such download');
  } catch (err) {
    if (res.headersSent) {
      res.destroy();
      return true;
    }
    if (err instanceof HttpError) {
      sendJson(res, err.status, { error: { code: err.code, message: err.message } });
    } else if (err instanceof SyntaxError || err instanceof URIError) {
      sendJson(res, 400, { error: { code: 'BAD_REQUEST', message: 'Malformed path or JSON body' } });
    } else {
      console.error('download route error:', err instanceof Error ? err.message : err);
      sendJson(res, 500, { error: { code: 'INTERNAL_ERROR', message: 'Internal server error' } });
    }
    return true;
  }
}
