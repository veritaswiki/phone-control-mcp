import crypto from 'node:crypto';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { PhoneController } from './lib/phone-controller.mjs';
import { SshTransport } from './lib/ssh-transport.mjs';

const LISTEN_HOST = '127.0.0.1';
const PROTOCOL_VERSION = '2025-03-26';
const MAX_BODY_BYTES = 4 * 1024 * 1024;
const DEFAULT_SSE_KEEPALIVE_MS = 10_000;
const DEFAULT_NON_SSE_SYNC_WAIT_MS = 45_000;
const STREAMABLE_LONG_TOOLS = new Set(['phone_exec', 'phone_act']);

const READ_ONLY_ANNOTATIONS = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

const ACTION_ANNOTATIONS = Object.freeze({
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: true,
});

export const TOOLS = Object.freeze([
  {
    name: 'phone_observe',
    description:
      'Observe the Android phone in ONE call: returns a compressed real-time screen screenshot (MCP native image block), compact interactive UI accessibility tree with pixel centers & 0..1000 normalized coordinates, and device state (foreground app/activity, screen wake/lock state, battery, default IME).',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        include_screenshot: { type: 'boolean', description: 'Include compressed screenshot image block (default true).' },
        include_ui_tree: { type: 'boolean', description: 'Include compact interactive UI hierarchy tree (default true).' },
        include_device_state: { type: 'boolean', description: 'Include screen/foreground/battery/IME snapshot (default true).' },
        max_dim: { type: 'integer', description: 'Max image edge in pixels (320..1600, default 1024).' },
        quality: { type: 'integer', description: 'JPEG/WebP quality (30..95, default 72).' },
        format: { type: 'string', enum: ['jpeg', 'webp', 'png'], description: 'Image format (default jpeg).' },
        max_elements: { type: 'integer', description: 'Max UI elements to return (10..200, default 80).' },
      },
    },
  },
  {
    name: 'phone_act',
    description:
      'Run Android UI actions in order, then return a screenshot and UI tree unless observe_after is false.',
    annotations: ACTION_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        actions: {
          type: 'array',
          description: 'Ordered list of 1..25 action objects.',
          items: {
            type: 'object',
            properties: {
              type: {
                type: 'string',
                enum: ['tap', 'double_tap', 'long_press', 'swipe', 'type_text', 'key', 'wake', 'open_app', 'open_url', 'wait_ms'],
              },
              x: { type: 'number' },
              y: { type: 'number' },
              x1: { type: 'number' },
              y1: { type: 'number' },
              x2: { type: 'number' },
              y2: { type: 'number' },
              element_text: { type: 'string' },
              element_desc: { type: 'string' },
              element_id: { type: 'string' },
              element_index: { type: 'integer' },
              text: { type: 'string' },
              method: { type: 'string', enum: ['auto', 'adbkeyboard', 'input'] },
              clear_first: { type: 'boolean' },
              press_enter: { type: 'boolean' },
              keycode: { type: 'string', description: 'Key name like HOME, BACK, ENTER, RECENTS, WAKEUP, SLEEP, VOLUME_UP, or numeric keycode.' },
              package: { type: 'string' },
              activity: { type: 'string' },
              url: { type: 'string' },
              ms: { type: 'integer' },
              duration_ms: { type: 'integer' },
              interval_ms: { type: 'integer' },
            },
            required: ['type'],
          },
        },
        coord_space: {
          type: 'string',
          enum: ['pixel', 'normalized_1000'],
          description: 'Coordinate space for x/y inputs (default pixel).',
        },
        observe_after: { type: 'boolean', description: 'Capture updated screenshot + UI tree after actions finish (default true).' },
        observe_delay_ms: { type: 'integer', description: 'Delay before post-action observation in ms (0..10000, default 450).' },
        include_screenshot: { type: 'boolean' },
        include_ui_tree: { type: 'boolean' },
        max_dim: { type: 'integer' },
        quality: { type: 'integer' },
        format: { type: 'string', enum: ['jpeg', 'webp', 'png'] },
        max_elements: { type: 'integer' },
      },
      required: ['actions'],
    },
  },
  {
    name: 'phone_exec',
    description:
      'Persistent SSH shell on Android with background jobs, progress events and output redaction.',
    annotations: ACTION_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        script: { type: 'string', description: 'Shell script to execute in the persistent Android shell.' },
        session_id: { type: 'string', description: 'Logical persistent session identifier (default "default").' },
        cwd: { type: 'string', description: 'Optional Android directory to cd into before running script.' },
        timeout_ms: { type: 'integer', description: 'Command timeout in ms (1000..300000, default 60000).' },
        sync_wait_ms: { type: 'integer', description: 'Max wait time in ms when polling wait_exec_id (0..45000).' },
        max_output_chars: { type: 'integer', description: 'Max redacted output chars (1000..64000, default 24000).' },
        bg: { type: 'boolean', description: 'Run script asynchronously and return exec_id immediately.' },
        wait_exec_id: { type: 'string', description: 'Wait for or inspect a background exec_id.' },
        kill_exec_id: { type: 'string', description: 'Terminate a running background exec_id.' },
        tail_lines: { type: 'integer', description: 'Trailing lines to return when inspecting wait_exec_id (1..2000, default 200).' },
        reset_session: { type: 'boolean', description: 'Restart the persistent shell before executing script.' },
        close_session: { type: 'boolean', description: 'Close the persistent shell without running a script.' },
        allow_power_action: { type: 'boolean', description: 'Explicitly opt in to reboot/shutdown commands.' },
      },
    },
  },
  {
    name: 'phone_file',
    description:
      'Transfer, inspect, read, write, or manage files on the Android phone (list, stat, read_text, write_text, mkdir, delete, pull_to_host, push_from_host) with isolated host transfer staging and protected-path guardrails.',
    annotations: ACTION_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        op: {
          type: 'string',
          enum: ['list', 'stat', 'read_text', 'write_text', 'mkdir', 'delete', 'pull_to_host', 'push_from_host'],
          description: 'File operation.',
        },
        path: { type: 'string', description: 'Absolute Android path (e.g. /sdcard/Download/demo.txt).' },
        content: { type: 'string', description: 'UTF-8 content for write_text (<= 2 MiB).' },
        start_line: { type: 'integer', description: '1-based start line for read_text.' },
        end_line: { type: 'integer', description: '1-based end line for read_text.' },
        max_entries: { type: 'integer', description: 'Max entries for list (1..500, default 150).' },
        host_filename: { type: 'string', description: 'Plain filename inside the isolated host xfer directory for pull_to_host / push_from_host.' },
      },
      required: ['op'],
    },
  },
]);

function constantTimeTokenMatch(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function writeSseFrame(res, payload) {
  if (res.writableEnded || res.destroyed) return;
  res.write(`data: ${JSON.stringify(payload)}\n\n`);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let bytes = 0;
    req.on('data', (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        const err = new Error('Request payload exceeds 4 MiB limit');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

export function createPhoneMcpServer(options = {}) {
  const port = Number(options.port ?? process.env.PHONE_MCP_PORT ?? 8080);
  const token = String(options.token ?? process.env.PHONE_MCP_TOKEN ?? '').trim();
  if (!/^[A-Za-z0-9._~+/-]{32,}={0,2}$/.test(token)) throw new Error('Set PHONE_MCP_TOKEN to a random token of at least 32 characters');
  const controller = options.controller ?? new PhoneController(
    options.transport ?? new SshTransport({ sshHost: options.sshHost }), options,
  );
  const sseKeepaliveMs = Number(options.sseKeepaliveMs || DEFAULT_SSE_KEEPALIVE_MS);
  const nonSseSyncWaitMs = Number(options.nonSseSyncWaitMs || DEFAULT_NON_SSE_SYNC_WAIT_MS);
  const handlers = new Map([
    ['phone_observe', (args, ctx) => controller.observe(args, ctx)],
    ['phone_act', (args, ctx) => controller.act(args, ctx)],
  ]);
  if (options.advanced ?? (process.env.PHONE_MCP_ADVANCED === '1')) {
    handlers.set('phone_exec', (args, ctx) => controller.exec(args, ctx));
    handlers.set('phone_file', (args, ctx) => controller.fileOp(args, ctx));
  }
  const tools = TOOLS.filter(({ name }) => handlers.has(name));
  const manifest = crypto.createHash('sha256').update(JSON.stringify(tools)).digest('hex');

  let boundPort = port;

  const server = http.createServer(async (req, res) => {
    if (req.headers.origin !== undefined) return sendJson(res, 403, { error: 'Browser origins are not supported' });
    if (!constantTimeTokenMatch(req.headers.authorization, `Bearer ${token}`)) {
      return sendJson(res, 401, { error: 'Unauthorized' }, { 'www-authenticate': 'Bearer' });
    }
    const pathname = req.url.split('?')[0];
    if (pathname === '/healthz' && req.method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        service: 'phone-control-mcp',
        version: '1.0.0',
        protocol: PROTOCOL_VERSION,
        tools: tools.map((t) => t.name),
        manifest_sha256: manifest,
      });
    }

    if (pathname !== '/mcp') {
      return sendJson(res, 404, { error: 'Not found' });
    }

    if (req.method === 'DELETE') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { allow: 'POST, DELETE' });
      res.end();
      return;
    }

    let raw;
    let msg;
    try {
      raw = await readBody(req);
      msg = JSON.parse(raw);
    } catch (err) {
      const status = err?.statusCode === 413 ? 413 : 400;
      return sendJson(res, status, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Invalid request body' },
      });
    }

    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } });
    }
    const sessionId = req.headers['mcp-session-id'] || crypto.randomUUID();
    const extraHeaders = { 'mcp-session-id': String(sessionId) };

    if (msg.id === undefined || msg.id === null) {
      if (String(msg.method || '').startsWith('notifications/')) {
        res.writeHead(202, extraHeaders);
        res.end();
        return;
      }
    }

    const { id, method, params } = msg;

    try {
      if (method === 'initialize') {
        return sendJson(
          res,
          200,
          {
            jsonrpc: '2.0',
            id,
            result: {
              protocolVersion: PROTOCOL_VERSION,
              capabilities: { tools: { listChanged: false } },
              serverInfo: { name: 'phone-control-mcp', version: '1.0.0' },
            },
          },
          extraHeaders,
        );
      }

      if (method === 'ping') {
        return sendJson(res, 200, { jsonrpc: '2.0', id, result: {} }, extraHeaders);
      }

      if (method === 'tools/list') {
        return sendJson(res, 200, { jsonrpc: '2.0', id, result: { tools } }, extraHeaders);
      }

      if (method === 'tools/call') {
        const toolName = params?.name;
        const handler = handlers.get(toolName);
        if (!handler || id == null) {
          return sendJson(res, 200, { jsonrpc: '2.0', id: id ?? null, error: { code: -32602, message: 'Unknown tool or missing request ID' } }, extraHeaders);
        }
        const toolArgs = params?.arguments || {};

        const acceptHeader = String(req.headers.accept || '').toLowerCase();
        const wantsSse = acceptHeader.includes('text/event-stream') && STREAMABLE_LONG_TOOLS.has(toolName);
        const progressToken = params?._meta?.progressToken ?? `${toolName}:${String(id)}`;

        const formatResult = (out) => ({
          content: out.content || [{ type: 'text', text: JSON.stringify(out.payload) }],
          structuredContent: out.payload,
          isError: Boolean(out.isError),
        });

        if (wantsSse) {
          res.writeHead(200, {
            'content-type': 'text/event-stream; charset=utf-8',
            'cache-control': 'no-cache, no-store, no-transform',
            connection: 'keep-alive',
            'x-accel-buffering': 'no',
            ...extraHeaders,
          });
          res.flushHeaders?.();
          let progressTick = 0;
          const startedAt = Date.now();
          const emitProgress = (detail = null) => {
            if (res.writableEnded || res.destroyed) return;
            progressTick += 1;
            try {
              res.write(': keepalive\n\n');
            } catch {}
            writeSseFrame(res, {
              jsonrpc: '2.0',
              method: 'notifications/progress',
              params: {
                progressToken,
                progress: progressTick,
                elapsed_ms: Date.now() - startedAt,
                message: detail || `${toolName} running`,
              },
            });
          };
          const timer = setInterval(() => emitProgress(), sseKeepaliveMs);
          if (typeof timer.unref === 'function') timer.unref();
          const stopTimer = () => clearInterval(timer);
          req.on('close', stopTimer);

          try {
            const out = await handler(toolArgs, {
              isSse: true,
              nonSseSyncWaitMs,
              onProgress: emitProgress,
            });
            stopTimer();
            writeSseFrame(res, { jsonrpc: '2.0', id, result: formatResult(out) });
            res.end();
            return;
          } catch (err) {
            stopTimer();
            const payload = { ok: false, code: err?.code || 'TOOL_ERROR', message: err?.message || 'Tool execution failed' };
            writeSseFrame(res, {
              jsonrpc: '2.0',
              id,
              result: {
                content: [{ type: 'text', text: JSON.stringify(payload) }],
                structuredContent: payload,
                isError: true,
              },
            });
            res.end();
            return;
          }
        }

        try {
          const out = await handler(toolArgs, { isSse: false, nonSseSyncWaitMs });
          return sendJson(res, 200, { jsonrpc: '2.0', id, result: formatResult(out) }, extraHeaders);
        } catch (err) {
          const payload = { ok: false, code: err?.code || 'TOOL_ERROR', message: err?.message || 'Tool execution failed' };
          return sendJson(
            res,
            200,
            {
              jsonrpc: '2.0',
              id,
              result: {
                content: [{ type: 'text', text: JSON.stringify(payload) }],
                structuredContent: payload,
                isError: true,
              },
            },
            extraHeaders,
          );
        }
      }

      return sendJson(
        res,
        200,
        { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } },
        extraHeaders,
      );
    } catch (err) {
      return sendJson(
        res,
        500,
        { jsonrpc: '2.0', id, error: { code: -32603, message: err.message } },
        extraHeaders,
      );
    }
  });

  server.requestTimeout = 600_000;
  server.headersTimeout = 15_000;
  server.keepAliveTimeout = 65_000;

  return {
    server,
    controller,
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, LISTEN_HOST, () => {
          server.off('error', reject);
          const addr = server.address();
          boundPort = addr && typeof addr === 'object' ? addr.port : port;
          resolve({ host: LISTEN_HOST, port: boundPort });
        });
      });
    },
    stop() {
      controller.shutdown();
      return new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const app = createPhoneMcpServer();
  delete process.env.PHONE_MCP_TOKEN;
  await app.start();
  process.once('SIGINT', () => app.stop());
  process.once('SIGTERM', () => app.stop());
}
