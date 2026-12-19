import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { checkDeletePathSafety, checkShellSafety, normalizeAndroidPath } from '../lib/safety.mjs';
import { parseUiHierarchyXml, findElementCenter } from '../lib/ui-parser.mjs';
import { redactText } from '../lib/redact.mjs';
import { createPhoneMcpServer } from '../server.mjs';

test('safety blocks fatal rm, block device writes, bootloader, and transport suicide', () => {
  assert.equal(checkShellSafety('rm -rf /').allowed, false);
  assert.equal(checkShellSafety('rm -fr /data').allowed, false);
  assert.equal(checkShellSafety('rm --no-preserve-root -rf /tmp/x').allowed, false);
  assert.equal(checkShellSafety('dd if=/dev/zero of=/dev/block/sda1').allowed, false);
  assert.equal(checkShellSafety('reboot bootloader').allowed, false);
  assert.equal(checkShellSafety('pkill -9 sshd').allowed, false);
  assert.equal(checkShellSafety('rm -rf /data/adb/example/state').allowed, false);
  assert.equal(checkShellSafety('reboot').allowed, false);
  assert.equal(checkShellSafety('reboot', { allowPowerAction: true }).allowed, true);
  assert.equal(checkShellSafety('ls -la /data/local/tmp && id').allowed, true);
  assert.equal(checkShellSafety('rm -f /data/local/tmp/test.txt').allowed, true);
});

test('delete path safety blocks protected top-level and transport paths', () => {
  assert.equal(checkDeletePathSafety('/').allowed, false);
  assert.equal(checkDeletePathSafety('/data/adb').allowed, false);
  assert.equal(checkDeletePathSafety('/data/adb/example/state').allowed, false);
  assert.equal(checkDeletePathSafety('/sdcard').allowed, false);
  assert.equal(checkDeletePathSafety('/sdcard/Download/sample.txt').allowed, true);
  assert.equal(normalizeAndroidPath('/sdcard/Download/../test.txt'), '/sdcard/test.txt');
});

test('ui-parser extracts interactive centers and normalized 1000 coordinates', () => {
  const xml = `<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
  <hierarchy rotation="0">
    <node index="0" text="" resource-id="" class="android.widget.FrameLayout" clickable="false" bounds="[0,0][1080,1920]">
      <node index="1" text="搜索" resource-id="com.demo:id/search_box" class="android.widget.EditText" clickable="true" focused="true" bounds="[100,200][980,360]" />
      <node index="2" text="" content-desc="确认按钮" resource-id="com.demo:id/ok_btn" class="android.widget.Button" clickable="true" bounds="[400,1000][680,1200]" />
    </node>
  </hierarchy>`;
  const parsed = parseUiHierarchyXml(xml, { screenWidth: 1080, screenHeight: 1920, maxElements: 20 });
  assert.equal(parsed.returned_elements, 2);
  assert.deepEqual(parsed.elements[0].center, [540, 280]);
  assert.deepEqual(parsed.elements[0].norm1000, [500, 146]);
  assert.equal(parsed.elements[0].id, 'search_box');
  assert.ok(parsed.elements[0].flags.includes('edit'));
  const hit = findElementCenter(parsed.elements, { element_desc: '确认按钮' });
  assert.deepEqual(hit.center, [540, 1100]);
});

test('redactText scrubs bearer and URI credentials', () => {
  const value = 'x'.repeat(24);
  const sample = `Bearer ${value} and https://demo:${value}@example.invalid/path`;
  const redacted = redactText(sample);
  assert.ok(redacted.includes('[REDACTED:BEARER_TOKEN]'));
  assert.ok(redacted.includes('[REDACTED:CREDENTIAL_URI]'));
});

test('local UI mode rejects browser requests and privileged operations', async (t) => {
  assert.throws(() => createPhoneMcpServer({ token: 'short' }), /PHONE_MCP_TOKEN/);
  const token = crypto.randomUUID();
  const calls = [];
  const srv = createPhoneMcpServer({ token, port: 0, advanced: false, transport: {
    execText: async (cmd) => { calls.push(cmd); return { exitCode: 0 }; },
    closeControlMaster() {},
  } });
  const { host, port } = await srv.start();
  t.after(() => srv.stop());
  assert.equal(host, '127.0.0.1');
  const post = (msg, headers = {}) => fetch(`http://${host}:${port}/mcp`, {
    method: 'POST', headers: { authorization: `Bearer ${token}`, ...headers }, body: JSON.stringify(msg),
  });
  const list = { jsonrpc: '2.0', id: 1, method: 'tools/list' };
  assert.equal((await post(list, { origin: 'https://example.invalid' })).status, 403);
  assert.equal((await post(list, { authorization: `Bearer ${crypto.randomUUID()}` })).status, 401);
  assert.equal((await post(null)).status, 400);
  const { result } = await (await post(list)).json();
  assert.deepEqual(result.tools.map(t => t.name), ['phone_observe', 'phone_act']);
  const call = async (name, args) => (await post({ ...list, method: 'tools/call', params: { name, arguments: args } })).json();
  for (const name of ['phone_exec', 'phone_file']) assert.equal((await call(name, {})).error.code, -32602);
  const act = action => call('phone_act', { actions: [action], observe_after: false });
  assert.equal((await act({ type: 'shell', command: 'echo test' })).result.isError, true);
  assert.deepEqual(calls, []);
  assert.equal((await act({ type: 'tap', x: 42, y: 75 })).result.isError, false);
  assert.deepEqual(calls, ['input tap 42 75']);
});

test('local MCP requires a token and serves phone tools and progress', async () => {
  assert.throws(() => createPhoneMcpServer({ token: '' }), /PHONE_MCP_TOKEN/);
  const token = crypto.randomUUID();
  const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  const fakeController = {
    observe: async () => ({
      payload: { ok: true, device: { model: null } },
      content: [
        { type: 'image', data: 'AA==', mimeType: 'image/jpeg' },
        { type: 'text', text: '{"ok":true}' },
      ],
      isError: false,
    }),
    act: async () => ({ payload: { ok: true, steps_executed: 1 }, isError: false }),
    exec: async (_args, ctx) => {
      await new Promise((r) => setTimeout(r, 80));
      if (ctx.onProgress) ctx.onProgress('halfway');
      return { payload: { ok: true, output: 'hello', exit_code: 0 }, isError: false };
    },
    fileOp: async () => ({ payload: { ok: true }, isError: false }),
    shutdown: () => {},
  };
  const srv = createPhoneMcpServer({
    token,
    port: 0,
    advanced: true,
    sseKeepaliveMs: 30,
    controller: fakeController,
  });
  const { port } = await srv.start();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    assert.equal((await fetch(`${baseUrl}/mcp`, { method: 'POST' })).status, 401);
    const health = await fetch(`${baseUrl}/healthz`, { headers }).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.deepEqual(health.tools, [
      'phone_observe',
      'phone_act',
      'phone_exec',
      'phone_file',
    ]);

    const listResp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    }).then((r) => r.json());
    assert.equal(listResp.result.tools.length, 4);
    const byName = Object.fromEntries(listResp.result.tools.map((t) => [t.name, t]));
    assert.deepEqual(Object.keys(byName), [
      'phone_observe',
      'phone_act',
      'phone_exec',
      'phone_file',
    ]);

    const obsResp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'phone_observe', arguments: {} },
      }),
    }).then((r) => r.json());
    assert.equal(obsResp.result.content[0].type, 'image');
    assert.equal(obsResp.result.content[0].mimeType, 'image/jpeg');

    const sseResp = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        ...headers,
        accept: 'text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: { name: 'phone_exec', arguments: { script: 'echo hi' } },
      }),
    });
    assert.equal(sseResp.status, 200);
    assert.ok(sseResp.headers.get('content-type').includes('text/event-stream'));
    const sseText = await sseResp.text();
    assert.ok(sseText.includes(': keepalive'));
    assert.ok(sseText.includes('notifications/progress'));
    assert.ok(sseText.includes('"output":"hello"'));
  } finally {
    await srv.stop();
  }
});
