import {
  handleBootstrap,
  handleDeleteUserDevice,
  handleMe,
} from './bootstrap.js';
import type { Env, WorkerDeps } from './env.js';
import { ApiError, notFound } from './errors.js';
import { errorResponse, jsonResponse } from './http.js';
import {
  handleEmailStart,
  handleEmailVerify,
  handleLogout,
  handleRefresh,
} from './login.js';
import {
  handleOpsDeleteDevice,
  handleOpsListHomeLines,
  handleOpsPolicyPreview,
  handleOpsPutAiList,
  handleOpsPutCatalog,
  handleOpsPutHomeLines,
  handleOpsPutPolicy,
  handleOpsUpsertUser,
} from './ops.js';
import { handleRelayRevocationsText, handleRelaySync } from './relay.js';
import { handleOpsPutRelease, handleReleaseFeed } from './release.js';
import {
  handleOpsTelemetryBuilds,
  handleOpsTelemetryDevice,
  handleOpsTelemetrySummary,
  handleOpsTelemetryTrend,
  handleTelemetryIngest,
  pruneTelemetry,
} from './telemetry.js';

function parsePositiveIdSegment(raw: string): number {
  if (!/^[1-9][0-9]*$/.test(raw)) {
    throw new ApiError(400, 'INVALID_ID', 'Device id must be a positive integer');
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new ApiError(400, 'INVALID_ID', 'Device id is out of range');
  }
  return parsed;
}

export function createWorkerHandler(deps: WorkerDeps = {}): ExportedHandler<Env> {
  const nowSeconds = deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000));

  return {
    async fetch(request: Request, env: Env): Promise<Response> {
      try {
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method.toUpperCase();
        const nowSecs = nowSeconds();

        if (method === 'GET' && path === '/api/v1/health') {
          return jsonResponse(200, {
            ok: true,
            version: '0.1.0',
            buildSha: env.BUILD_SHA ?? 'dev',
          });
        }

        if (method === 'POST' && path === '/api/v1/auth/email/start') {
          return await handleEmailStart(request, env, deps, nowSecs);
        }
        if (method === 'POST' && path === '/api/v1/auth/email/verify') {
          return await handleEmailVerify(request, env, nowSecs);
        }
        if (method === 'POST' && path === '/api/v1/auth/refresh') {
          return await handleRefresh(request, env, nowSecs);
        }
        if (method === 'POST' && path === '/api/v1/auth/logout') {
          return await handleLogout(request, env, nowSecs);
        }
        if (method === 'GET' && path === '/api/v1/bootstrap') {
          return await handleBootstrap(request, env, nowSecs);
        }
        if (method === 'GET' && path === '/api/v1/release') {
          return await handleReleaseFeed(env);
        }
        if (method === 'GET' && path === '/api/v1/release/windows') {
          return await handleReleaseFeed(env, 'windows');
        }
        if (method === 'GET' && path === '/api/v1/me') {
          return await handleMe(request, env, nowSecs);
        }

        if (method === 'POST' && path === '/api/v1/telemetry') {
          return await handleTelemetryIngest(request, env, nowSecs);
        }

        const userDeviceMatch = /^\/api\/v1\/devices\/([^/]+)$/.exec(path);
        if (method === 'DELETE' && userDeviceMatch?.[1]) {
          const deviceId = parsePositiveIdSegment(userDeviceMatch[1]);
          return await handleDeleteUserDevice(request, env, nowSecs, deviceId);
        }

        // Operator surface
        if (method === 'PUT' && path === '/api/v1/ops/users') {
          return await handleOpsUpsertUser(request, env, nowSecs);
        }
        if (method === 'PUT' && path === '/api/v1/ops/home-lines') {
          return await handleOpsPutHomeLines(request, env, nowSecs);
        }
        if (method === 'GET' && path === '/api/v1/ops/home-lines') {
          return await handleOpsListHomeLines(request, env);
        }
        if (method === 'PUT' && path === '/api/v1/ops/ai-list') {
          return await handleOpsPutAiList(request, env, nowSecs);
        }
        if (method === 'PUT' && path === '/api/v1/ops/catalog') {
          return await handleOpsPutCatalog(request, env, nowSecs);
        }
        if (method === 'POST' && path === '/api/v1/ops/policy/preview') {
          return await handleOpsPolicyPreview(request, env, nowSecs);
        }
        if (method === 'PUT' && path === '/api/v1/ops/policy') {
          return await handleOpsPutPolicy(request, env, nowSecs);
        }

        if (method === 'PUT' && path === '/api/v1/ops/release') {
          return await handleOpsPutRelease(request, env, nowSecs);
        }
        if (method === 'PUT' && path === '/api/v1/ops/release/windows') {
          return await handleOpsPutRelease(request, env, nowSecs, 'windows');
        }

        if (method === 'GET' && path === '/api/v1/ops/telemetry/summary') {
          return await handleOpsTelemetrySummary(request, env, nowSecs);
        }
        if (method === 'GET' && path === '/api/v1/ops/telemetry/builds') {
          return await handleOpsTelemetryBuilds(request, env, nowSecs);
        }
        if (method === 'GET' && path === '/api/v1/ops/telemetry/trend') {
          return await handleOpsTelemetryTrend(request, env, nowSecs);
        }
        const opsTelemetryDeviceMatch = /^\/api\/v1\/ops\/telemetry\/devices\/([^/]+)$/.exec(path);
        if (method === 'GET' && opsTelemetryDeviceMatch?.[1]) {
          const deviceId = parsePositiveIdSegment(opsTelemetryDeviceMatch[1]);
          return await handleOpsTelemetryDevice(request, env, nowSecs, deviceId);
        }

        const opsDeviceMatch = /^\/api\/v1\/ops\/devices\/([^/]+)$/.exec(path);
        if (method === 'DELETE' && opsDeviceMatch?.[1]) {
          const deviceId = parsePositiveIdSegment(opsDeviceMatch[1]);
          return await handleOpsDeleteDevice(request, env, nowSecs, deviceId);
        }

        // Node relay sync surface
        if (method === 'GET' && path === '/api/v1/relay/sync') {
          return await handleRelaySync(request, env, nowSecs);
        }
        if (method === 'GET' && path === '/api/v1/relay/revocations') {
          return await handleRelayRevocationsText(request, env, nowSecs);
        }

        throw notFound('NOT_FOUND', `No route for ${method} ${path}`);
      } catch (err) {
        return errorResponse(err);
      }
    },

    async scheduled(_event: ScheduledController, env: Env): Promise<void> {
      const nowSecs = nowSeconds();
      const sessionRetentionCutoff = nowSecs - 30 * 24 * 3600;
      const rateLimitCutoff = nowSecs - 3600;
      // revocation_clock.seq advances only inside revoke transactions. A cron
      // heartbeat bump would make every relay reload an unchanged snapshot.
      await env.DB.batch([
        env.DB.prepare('DELETE FROM auth_challenges WHERE expires_at < ?1').bind(nowSecs - 3600),
        env.DB.prepare(
          'DELETE FROM sessions WHERE (revoked_at IS NOT NULL AND revoked_at < ?1) OR expires_at < ?1',
        ).bind(sessionRetentionCutoff),
        env.DB.prepare('DELETE FROM rate_limits WHERE window_start < ?1').bind(rateLimitCutoff),
      ]);
      await pruneTelemetry(env.DB, nowSecs);
    },
  };
}

export default createWorkerHandler();
