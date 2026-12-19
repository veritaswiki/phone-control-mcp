import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { appendAuditEvent, ensurePrivateDir } from './audit.mjs';
import { compressScreenshot } from './image-util.mjs';
import { redactText, truncateRedacted } from './redact.mjs';
import { checkDeletePathSafety, checkShellSafety, normalizeAndroidPath } from './safety.mjs';
import { PersistentPhoneSessionManager, shellQuote } from './ssh-transport.mjs';
import { findElementCenter, parseUiHierarchyXml } from './ui-parser.mjs';

const ADB_IME_ID = 'com.android.adbkeyboard/.AdbIME';

const KEYCODE_MAP = Object.freeze({
  HOME: '3',
  BACK: '4',
  CALL: '5',
  ENDCALL: '6',
  DPAD_UP: '19',
  DPAD_DOWN: '20',
  DPAD_LEFT: '21',
  DPAD_RIGHT: '22',
  DPAD_CENTER: '23',
  VOLUME_UP: '24',
  VOLUME_DOWN: '25',
  POWER: '26',
  CAMERA: '27',
  CLEAR: '28',
  TAB: '61',
  SPACE: '62',
  ENTER: '66',
  DEL: '67',
  BACKSPACE: '67',
  MENU: '82',
  SEARCH: '84',
  MEDIA_PLAY_PAUSE: '85',
  MEDIA_NEXT: '87',
  MEDIA_PREVIOUS: '88',
  ESCAPE: '111',
  FORWARD_DEL: '112',
  MOVE_HOME: '122',
  MOVE_END: '123',
  VOLUME_MUTE: '164',
  APP_SWITCH: '187',
  RECENTS: '187',
  SLEEP: '223',
  WAKEUP: '224',
  PASTE: '279',
});

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isSimpleAsciiForInputText(text) {
  return /^[A-Za-z0-9._:@/+-]+$/.test(text);
}

function parseDeviceState(raw) {
  const sections = {};
  let current = '';
  for (const line of String(raw || '').split('\n')) {
    const marker = /^===([A-Z_]+)===$/.exec(line.trim());
    if (marker) {
      current = marker[1];
      sections[current] = [];
    } else if (current) {
      sections[current].push(line);
    }
  }

  const sizeText = (sections.WM_SIZE || []).join('\n');
  const sizeMatch = /Override size:\s*(\d+)x(\d+)/.exec(sizeText) || /Physical size:\s*(\d+)x(\d+)/.exec(sizeText);
  const width = sizeMatch ? Number(sizeMatch[1]) : 1080;
  const height = sizeMatch ? Number(sizeMatch[2]) : 1920;

  const focusText = (sections.FOCUS || []).join('\n');
  const currentFocusMatch = /mCurrentFocus=Window\{[^\s]+\s+\S+\s+([^}\s]+)/.exec(focusText);
  const focusedAppMatch = /mFocusedApp=ActivityRecord\{[^\s]+\s+\S+\s+([^\s}]+)/.exec(focusText);
  const activeComponent = currentFocusMatch?.[1] || focusedAppMatch?.[1] || null;
  const activePackage = activeComponent && activeComponent.includes('/') ? activeComponent.split('/')[0] : activeComponent;

  const powerText = (sections.POWER || []).join('\n');
  const wakeMatch = /mWakefulness=(\w+)/.exec(powerText);
  const wakefulness = wakeMatch ? wakeMatch[1] : 'Unknown';
  const isLocked = /mShowingLockscreen=true|isStatusBarKeyguard=true|mDreamingLockscreen=true/.test(focusText);

  const batteryText = (sections.BATTERY || []).join('\n');
  const levelMatch = /level:\s*(\d+)/.exec(batteryText);
  const tempMatch = /temperature:\s*(\d+)/.exec(batteryText);
  const statusMatch = /status:\s*(\d+)/.exec(batteryText);

  const imeText = (sections.IME || []).join('').trim();
  const androidVersion = (sections.VERSION || []).join('').trim();
  const model = (sections.MODEL || []).join('').trim();

  return {
    model: model || null,
    android_version: androidVersion || null,
    screen: {
      width,
      height,
      wakefulness,
      screen_on: wakefulness === 'Awake',
      locked: isLocked,
    },
    foreground: {
      package: activePackage,
      component: activeComponent,
    },
    battery: {
      level: levelMatch ? Number(levelMatch[1]) : null,
      temp_c: tempMatch ? Number(tempMatch[1]) / 10 : null,
      charging: statusMatch ? Number(statusMatch[1]) === 2 : null,
    },
    default_ime: imeText || null,
  };
}

export class PhoneController {
  constructor(transport, options = {}) {
    this.transport = transport;
    this.sessions = new PersistentPhoneSessionManager(transport, options);
    this.auditPath = options.auditPath;
    this.hostXferDir =
      options.hostXferDir || path.join(os.homedir(), '.local', 'state', 'phone-control-mcp', 'xfer');
    this.lastScreenSize = { width: 1080, height: 1920 };
  }

  async fetchDeviceState() {
    const cmd = [
      'echo "===WM_SIZE==="; wm size 2>/dev/null',
      'echo "===FOCUS==="; dumpsys window displays 2>/dev/null | grep -E "mCurrentFocus|mFocusedApp|mShowingLockscreen|isStatusBarKeyguard" | head -n 8',
      'echo "===POWER==="; dumpsys power 2>/dev/null | grep -E "mWakefulness=" | head -n 2',
      'echo "===BATTERY==="; dumpsys battery 2>/dev/null | grep -E "level:|temperature:|status:" | head -n 4',
      'echo "===IME==="; settings get secure default_input_method 2>/dev/null',
      'echo "===VERSION==="; getprop ro.build.version.release 2>/dev/null',
      'echo "===MODEL==="; getprop ro.product.model 2>/dev/null',
    ].join('; ');
    const res = await this.transport.execText(cmd, { timeoutMs: 12_000 });
    const state = parseDeviceState(res.stdout);
    this.lastScreenSize = { width: state.screen.width, height: state.screen.height };
    return state;
  }

  async captureUiTree(screenWidth, screenHeight, maxElements = 80) {
    const tmpXml = `/data/local/tmp/.pmcp_ui_${crypto.randomBytes(4).toString('hex')}.xml`;
    const cmd = `umask 077; uiautomator dump ${tmpXml} >/dev/null 2>&1 && cat ${tmpXml}; rc=$?; rm -f ${tmpXml}; exit $rc`;
    const res = await this.transport.execText(cmd, { timeoutMs: 15_000 });
    if (res.exitCode !== 0 || !res.stdout.includes('<hierarchy')) {
      return {
        ok: false,
        error: res.stderr.trim() || 'uiautomator dump returned empty hierarchy',
        total_nodes: 0,
        returned_elements: 0,
        elements: [],
      };
    }
    const parsed = parseUiHierarchyXml(res.stdout, { screenWidth, screenHeight, maxElements });
    return { ok: true, ...parsed };
  }

  async captureCompressedScreenshot(options = {}) {
    const res = await this.transport.execBuffer('screencap -p', {
      timeoutMs: 15_000,
      maxBytes: 25 * 1024 * 1024,
    });
    if (res.exitCode !== 0 || res.stdout.length < 64) {
      throw new Error(`screencap failed (exit ${res.exitCode}): ${res.stderr.toString('utf8').trim()}`);
    }
    return compressScreenshot(res.stdout, {
      format: options.format || 'jpeg',
      maxDim: options.max_dim || 1024,
      quality: options.quality || 72,
    });
  }

  async observe(args = {}) {
    const startedAt = Date.now();
    const includeScreenshot = args.include_screenshot !== false;
    const includeUiTree = args.include_ui_tree !== false;
    const includeDeviceState = args.include_device_state !== false;
    const maxElements = Math.min(200, Math.max(10, Number(args.max_elements || 80)));

    const [deviceState, screenshotResult] = await Promise.all([
      includeDeviceState ? this.fetchDeviceState() : Promise.resolve(null),
      includeScreenshot
        ? this.captureCompressedScreenshot(args).catch((err) => ({ error: err.message }))
        : Promise.resolve(null),
    ]);

    const screenW = deviceState?.screen?.width || screenshotResult?.raw_width || this.lastScreenSize.width;
    const screenH = deviceState?.screen?.height || screenshotResult?.raw_height || this.lastScreenSize.height;
    this.lastScreenSize = { width: screenW, height: screenH };

    const uiTree = includeUiTree ? await this.captureUiTree(screenW, screenH, maxElements) : null;
    const durationMs = Date.now() - startedAt;

    const payload = {
      ok: true,
      duration_ms: durationMs,
      device: deviceState,
      screenshot: screenshotResult
        ? screenshotResult.error
          ? { ok: false, error: screenshotResult.error }
          : {
              ok: true,
              raw_width: screenshotResult.raw_width,
              raw_height: screenshotResult.raw_height,
              width: screenshotResult.width,
              height: screenshotResult.height,
              mime_type: screenshotResult.mime_type,
              bytes: screenshotResult.bytes,
            }
        : null,
      ui_tree: uiTree,
    };

    const content = [];
    if (screenshotResult && screenshotResult.base64) {
      content.push({
        type: 'image',
        data: screenshotResult.base64,
        mimeType: screenshotResult.mime_type,
      });
    }
    content.push({ type: 'text', text: redactText(JSON.stringify(payload)) });

    appendAuditEvent(this.auditPath, {
      tool: 'phone_observe',
      ok: true,
      duration_ms: durationMs,
      screenshot_bytes: screenshotResult?.bytes || 0,
      ui_elements: uiTree?.returned_elements || 0,
      foreground: deviceState?.foreground?.package || null,
    });

    return { payload, content, isError: false };
  }

  resolveCoords(x, y, coordSpace) {
    const nx = Number(x);
    const ny = Number(y);
    if (!Number.isFinite(nx) || !Number.isFinite(ny)) {
      const err = new Error('x and y must be finite numbers');
      err.code = 'INVALID_ARGS';
      throw err;
    }
    if (coordSpace === 'normalized_1000') {
      return [
        Math.round((Math.min(1000, Math.max(0, nx)) / 1000) * this.lastScreenSize.width),
        Math.round((Math.min(1000, Math.max(0, ny)) / 1000) * this.lastScreenSize.height),
      ];
    }
    return [Math.round(nx), Math.round(ny)];
  }

  resolveKeycode(raw) {
    if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 0 && raw <= 400) {
      return String(raw);
    }
    const text = String(raw || '').trim().toUpperCase().replace(/^KEYCODE_/, '');
    if (KEYCODE_MAP[text]) return KEYCODE_MAP[text];
    if (/^\d{1,3}$/.test(text)) return text;
    if (/^[A-Z0-9_]+$/.test(text)) return `KEYCODE_${text}`;
    const err = new Error(`Unsupported keycode: ${raw}`);
    err.code = 'INVALID_ARGS';
    throw err;
  }

  async typeTextOnPhone(action) {
    const text = String(action.text ?? '');
    const method = String(action.method || 'auto').toLowerCase();
    const clearFirst = Boolean(action.clear_first);
    const pressEnter = Boolean(action.press_enter);

    const useAdbKeyboard =
      method === 'adbkeyboard' ||
      clearFirst ||
      (method === 'auto' && !isSimpleAsciiForInputText(text));

    if (!useAdbKeyboard) {
      const cmds = [`input text ${shellQuote(text)}`];
      if (pressEnter) cmds.push('input keyevent 66');
      const res = await this.transport.execText(cmds.join(' && '), { timeoutMs: 12_000 });
      return { ok: res.exitCode === 0, method: 'input_text', exit_code: res.exitCode };
    }

    const b64 = Buffer.from(text, 'utf8').toString('base64');
    const steps = [
      '__orig_ime=$(settings get secure default_input_method 2>/dev/null)',
      `ime enable ${ADB_IME_ID} >/dev/null 2>&1 || true`,
      `ime set ${ADB_IME_ID} >/dev/null 2>&1`,
      'sleep 0.25',
    ];
    if (clearFirst) {
      steps.push('am broadcast -a ADB_CLEAR_TEXT >/dev/null 2>&1');
      steps.push('sleep 0.1');
    }
    if (text.length > 0) {
      steps.push(`am broadcast -a ADB_INPUT_B64 --es msg ${shellQuote(b64)} >/dev/null 2>&1`);
      steps.push('sleep 0.15');
    }
    if (pressEnter) {
      steps.push('input keyevent 66');
    }
    steps.push(
      `if [ -n "$__orig_ime" ] && [ "$__orig_ime" != "null" ] && [ "$__orig_ime" != ${shellQuote(ADB_IME_ID)} ]; then ime set "$__orig_ime" >/dev/null 2>&1 || true; fi`,
    );

    const res = await this.transport.execText(steps.join('; '), { timeoutMs: 20_000 });
    return { ok: res.exitCode === 0, method: 'adbkeyboard_b64', exit_code: res.exitCode };
  }

  async act(args = {}, context = {}) {
    const startedAt = Date.now();
    const actions = Array.isArray(args.actions) ? args.actions : [];
    if (actions.length === 0 || actions.length > 25) {
      const err = new Error('actions must be a non-empty array of 1..25 items');
      err.code = 'INVALID_ARGS';
      throw err;
    }
    const coordSpace = args.coord_space === 'normalized_1000' ? 'normalized_1000' : 'pixel';
    const observeAfter = args.observe_after !== false;
    const observeDelayMs = Math.min(10_000, Math.max(0, Number(args.observe_delay_ms ?? 450)));

    let cachedElements = null;
    const stepResults = [];

    for (let idx = 0; idx < actions.length; idx += 1) {
      const action = actions[idx];
      if (!action || typeof action !== 'object') {
        const err = new Error(`actions[${idx}] must be an object`);
        err.code = 'INVALID_ARGS';
        throw err;
      }
      const type = String(action.type || '').trim().toLowerCase();
      if (typeof context.onProgress === 'function') {
        context.onProgress(`step ${idx + 1}/${actions.length}: ${type}`);
      }

      if (type === 'wait_ms') {
        const ms = Math.min(15_000, Math.max(20, Number(action.ms || 500)));
        await sleep(ms);
        stepResults.push({ step: idx, type, ok: true, ms });
        continue;
      }

      if (type === 'tap' || type === 'double_tap' || type === 'long_press') {
        let px;
        let py;
        let matched = null;
        if (action.x !== undefined && action.y !== undefined) {
          [px, py] = this.resolveCoords(action.x, action.y, coordSpace);
        } else {
          if (!cachedElements) {
            const tree = await this.captureUiTree(this.lastScreenSize.width, this.lastScreenSize.height, 150);
            cachedElements = tree.elements || [];
          }
          const found = findElementCenter(cachedElements, action);
          if (!found) {
            const err = new Error(
              `actions[${idx}] could not locate element matching selector`,
            );
            err.code = 'ELEMENT_NOT_FOUND';
            throw err;
          }
          [px, py] = found.center;
          matched = { i: found.i, text: found.text || null, desc: found.desc || null, id: found.id || null };
        }
        let cmd;
        if (type === 'tap') {
          cmd = `input tap ${px} ${py}`;
        } else if (type === 'double_tap') {
          const intervalSec = (Math.min(500, Math.max(30, Number(action.interval_ms || 80))) / 1000).toFixed(3);
          cmd = `input tap ${px} ${py}; sleep ${intervalSec}; input tap ${px} ${py}`;
        } else {
          const duration = Math.min(5000, Math.max(200, Number(action.duration_ms || 700)));
          cmd = `input swipe ${px} ${py} ${px} ${py} ${duration}`;
        }
        const res = await this.transport.execText(cmd, { timeoutMs: 12_000 });
        cachedElements = null;
        stepResults.push({ step: idx, type, ok: res.exitCode === 0, x: px, y: py, matched });
        continue;
      }

      if (type === 'swipe') {
        const [x1, y1] = this.resolveCoords(action.x1, action.y1, coordSpace);
        const [x2, y2] = this.resolveCoords(action.x2, action.y2, coordSpace);
        const duration = Math.min(5000, Math.max(50, Number(action.duration_ms || 300)));
        const res = await this.transport.execText(`input swipe ${x1} ${y1} ${x2} ${y2} ${duration}`, {
          timeoutMs: 12_000,
        });
        cachedElements = null;
        stepResults.push({ step: idx, type, ok: res.exitCode === 0, from: [x1, y1], to: [x2, y2], duration_ms: duration });
        continue;
      }

      if (type === 'type_text') {
        const res = await this.typeTextOnPhone(action);
        cachedElements = null;
        stepResults.push({ step: idx, type, ...res, chars: String(action.text ?? '').length });
        continue;
      }

      if (type === 'key') {
        const keycode = this.resolveKeycode(action.keycode ?? action.key);
        const res = await this.transport.execText(`input keyevent ${shellQuote(keycode)}`, { timeoutMs: 10_000 });
        cachedElements = null;
        stepResults.push({ step: idx, type, ok: res.exitCode === 0, keycode });
        continue;
      }

      if (type === 'wake') {
        const res = await this.transport.execText('input keyevent 224', { timeoutMs: 10_000 });
        cachedElements = null;
        stepResults.push({ step: idx, type, ok: res.exitCode === 0 });
        continue;
      }

      if (type === 'open_app') {
        const pkg = String(action.package || '').trim();
        if (!/^[A-Za-z0-9_.-]+$/.test(pkg)) {
          const err = new Error('open_app requires a valid Android package name');
          err.code = 'INVALID_ARGS';
          throw err;
        }
        let cmd;
        if (action.activity) {
          const act = String(action.activity).trim();
          if (!/^[A-Za-z0-9_.$/-]+$/.test(act)) {
            const err = new Error('Invalid activity name');
            err.code = 'INVALID_ARGS';
            throw err;
          }
          const target = act.includes('/') ? act : `${pkg}/${act}`;
          cmd = `am start -n ${shellQuote(target)}`;
        } else {
          cmd = `monkey -p ${shellQuote(pkg)} -c android.intent.category.LAUNCHER 1`;
        }
        const res = await this.transport.execText(cmd, { timeoutMs: 15_000 });
        cachedElements = null;
        stepResults.push({ step: idx, type, ok: res.exitCode === 0, package: pkg });
        continue;
      }

      if (type === 'open_url') {
        const url = String(action.url || '').trim();
        if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url)) {
          const err = new Error('open_url requires a valid URI scheme');
          err.code = 'INVALID_ARGS';
          throw err;
        }
        const res = await this.transport.execText(
          `am start -a android.intent.action.VIEW -d ${shellQuote(url)}`,
          { timeoutMs: 15_000 },
        );
        cachedElements = null;
        stepResults.push({ step: idx, type, ok: res.exitCode === 0, url });
        continue;
      }

      const err = new Error(`Unknown action type at actions[${idx}]: ${type}`);
      err.code = 'INVALID_ARGS';
      throw err;
    }

    let observation = null;
    let imageBlock = null;
    if (observeAfter) {
      if (observeDelayMs > 0) await sleep(observeDelayMs);
      const obs = await this.observe({
        include_screenshot: args.include_screenshot !== false,
        include_ui_tree: args.include_ui_tree !== false,
        include_device_state: true,
        max_dim: args.max_dim,
        quality: args.quality,
        format: args.format,
        max_elements: args.max_elements,
      });
      observation = obs.payload;
      imageBlock = obs.content.find((c) => c.type === 'image') || null;
    }

    const durationMs = Date.now() - startedAt;
    const allStepsOk = stepResults.every((s) => s.ok);
    const payload = {
      ok: allStepsOk,
      duration_ms: durationMs,
      steps_executed: stepResults.length,
      steps: stepResults,
      observation,
    };

    const content = [];
    if (imageBlock) content.push(imageBlock);
    content.push({ type: 'text', text: redactText(JSON.stringify(payload)) });

    appendAuditEvent(this.auditPath, {
      tool: 'phone_act',
      ok: allStepsOk,
      duration_ms: durationMs,
      steps: stepResults.map((s) => s.type),
    });

    return { payload, content, isError: !allStepsOk };
  }

  async exec(args = {}, context = {}) {
    const startedAt = Date.now();
    const sessionId = String(args.session_id || 'default');

    if (args.close_session) {
      const closed = this.sessions.closeSession(sessionId);
      appendAuditEvent(this.auditPath, { tool: 'phone_exec', op: 'close_session', session_id: sessionId });
      return { payload: closed, isError: false };
    }

    if (args.kill_exec_id) {
      const killed = this.sessions.killBackgroundJob(args.kill_exec_id);
      appendAuditEvent(this.auditPath, { tool: 'phone_exec', op: 'kill_exec_id', exec_id: args.kill_exec_id });
      return { payload: killed, isError: false };
    }

    if (args.wait_exec_id) {
      const waited = await this.sessions.waitBackgroundJob(args.wait_exec_id, {
        waitMs: args.sync_wait_ms ?? (context.isSse ? 45_000 : 15_000),
        tailLines: args.tail_lines,
        maxOutputChars: args.max_output_chars,
      });
      return { payload: waited, isError: !waited.ok };
    }

    const script = String(args.script || '').trim();
    if (!script) {
      const err = new Error('script is required unless close_session, wait_exec_id, or kill_exec_id is set');
      err.code = 'INVALID_ARGS';
      throw err;
    }

    const safety = checkShellSafety(script, { allowPowerAction: Boolean(args.allow_power_action) });
    if (!safety.allowed) {
      appendAuditEvent(this.auditPath, {
        tool: 'phone_exec',
        blocked: true,
        code: safety.code,
        session_id: sessionId,
      });
      const err = new Error(`${safety.code}: ${safety.reason}`);
      err.code = safety.code;
      throw err;
    }

    if (args.bg) {
      const job = this.sessions.startBackgroundJob(sessionId, script, {
        cwd: args.cwd,
        timeoutMs: args.timeout_ms,
      });
      const payload = {
        ok: true,
        exec_id: job.exec_id,
        session_id: job.session_id,
        status: job.status,
        cwd: job.cwd,
      };
      appendAuditEvent(this.auditPath, {
        tool: 'phone_exec',
        op: 'bg',
        exec_id: job.exec_id,
        session_id: sessionId,
      });
      return { payload, isError: false };
    }

    const timeoutMs = Math.min(300_000, Math.max(1000, Number(args.timeout_ms || 60_000)));
    const effectiveTimeout = context.isSse ? timeoutMs : Math.min(timeoutMs, Number(context.nonSseSyncWaitMs || 45_000));

    const result = await this.sessions.runInSession(sessionId, script, {
      cwd: args.cwd,
      timeoutMs: effectiveTimeout,
      maxOutputChars: args.max_output_chars,
      resetSession: Boolean(args.reset_session),
      onProgress: context.onProgress,
    });

    appendAuditEvent(this.auditPath, {
      tool: 'phone_exec',
      session_id: sessionId,
      exec_id: result.exec_id,
      status: result.status,
      exit_code: result.exit_code,
      duration_ms: Date.now() - startedAt,
    });

    return { payload: result, isError: !result.ok };
  }

  resolveSafeHostXferPath(name) {
    const raw = String(name || '').trim();
    if (!raw) {
      const err = new Error('host_filename is required');
      err.code = 'INVALID_ARGS';
      throw err;
    }
    const base = path.basename(raw);
    if (!base || base === '.' || base === '..' || base !== raw || /[\\/\0]/.test(base)) {
      const err = new Error('host_filename must be a plain filename without path separators');
      err.code = 'INVALID_ARGS';
      throw err;
    }
    ensurePrivateDir(this.hostXferDir);
    return path.join(this.hostXferDir, base);
  }

  async fileOp(args = {}) {
    const op = String(args.op || '').trim().toLowerCase();
    const startedAt = Date.now();

    if (op === 'list') {
      const dir = normalizeAndroidPath(args.path || '/sdcard');
      const maxEntries = Math.min(500, Math.max(1, Number(args.max_entries || 150)));
      const res = await this.transport.execText(
        `ls -la ${shellQuote(dir)} 2>&1 | head -n ${maxEntries + 3}`,
        { timeoutMs: 15_000 },
      );
      const { text, truncated } = truncateRedacted(res.stdout, 24_000);
      const payload = { ok: res.exitCode === 0, op, path: dir, listing: text, truncated };
      appendAuditEvent(this.auditPath, { tool: 'phone_file', op, path: dir, ok: payload.ok });
      return { payload, isError: !payload.ok };
    }

    if (op === 'stat') {
      const target = normalizeAndroidPath(args.path);
      const res = await this.transport.execText(
        `stat ${shellQuote(target)} 2>&1 && sha256sum ${shellQuote(target)} 2>/dev/null || true`,
        { timeoutMs: 15_000 },
      );
      const payload = { ok: res.exitCode === 0, op, path: target, info: redactText(res.stdout.trim()) };
      return { payload, isError: !payload.ok };
    }

    if (op === 'read_text') {
      const target = normalizeAndroidPath(args.path);
      const startLine = Math.max(1, Number(args.start_line || 1));
      const endLine = Math.min(startLine + 1200, Math.max(startLine, Number(args.end_line || startLine + 400)));
      const cmd = `sed -n '${startLine},${endLine}p' ${shellQuote(target)} 2>&1`;
      const res = await this.transport.execText(cmd, { timeoutMs: 15_000 });
      const { text, truncated, totalChars } = truncateRedacted(res.stdout, 32_000);
      const payload = {
        ok: res.exitCode === 0,
        op,
        path: target,
        start_line: startLine,
        end_line: endLine,
        content: text,
        truncated,
        total_chars: totalChars,
      };
      appendAuditEvent(this.auditPath, { tool: 'phone_file', op, path: target, ok: payload.ok });
      return { payload, isError: !payload.ok };
    }

    if (op === 'write_text') {
      const target = normalizeAndroidPath(args.path);
      const content = String(args.content ?? '');
      if (Buffer.byteLength(content, 'utf8') > 2 * 1024 * 1024) {
        const err = new Error('write_text content exceeds 2 MiB limit');
        err.code = 'PAYLOAD_TOO_LARGE';
        throw err;
      }
      const b64 = Buffer.from(content, 'utf8').toString('base64');
      const parent = path.posix.dirname(target);
      const cmd = `mkdir -p ${shellQuote(parent)} && base64 -d > ${shellQuote(target)}`;
      const res = await this.transport.execText(cmd, { stdin: b64, timeoutMs: 20_000 });
      const payload = {
        ok: res.exitCode === 0,
        op,
        path: target,
        bytes: Buffer.byteLength(content, 'utf8'),
        stderr: redactText(res.stderr.trim()),
      };
      appendAuditEvent(this.auditPath, { tool: 'phone_file', op, path: target, bytes: payload.bytes, ok: payload.ok });
      return { payload, isError: !payload.ok };
    }

    if (op === 'mkdir') {
      const target = normalizeAndroidPath(args.path);
      const res = await this.transport.execText(`mkdir -p ${shellQuote(target)}`, { timeoutMs: 10_000 });
      const payload = { ok: res.exitCode === 0, op, path: target };
      appendAuditEvent(this.auditPath, { tool: 'phone_file', op, path: target, ok: payload.ok });
      return { payload, isError: !payload.ok };
    }

    if (op === 'delete') {
      const check = checkDeletePathSafety(args.path);
      if (!check.allowed) {
        const err = new Error(`${check.code}: ${check.reason}`);
        err.code = check.code;
        throw err;
      }
      const res = await this.transport.execText(`rm -rf ${shellQuote(check.normalized)}`, { timeoutMs: 15_000 });
      const payload = { ok: res.exitCode === 0, op, path: check.normalized };
      appendAuditEvent(this.auditPath, { tool: 'phone_file', op, path: check.normalized, ok: payload.ok });
      return { payload, isError: !payload.ok };
    }

    if (op === 'pull_to_host') {
      const remote = normalizeAndroidPath(args.path);
      const hostFile = this.resolveSafeHostXferPath(args.host_filename || path.posix.basename(remote));
      const res = await this.transport.execBuffer(`cat ${shellQuote(remote)}`, {
        timeoutMs: 30_000,
        maxBytes: 25 * 1024 * 1024,
      });
      if (res.exitCode !== 0 || res.truncated) {
        const err = new Error(
          res.truncated
            ? 'Remote file exceeds 25 MiB pull limit'
            : `Failed to pull remote file: ${res.stderr.toString('utf8').trim()}`,
        );
        err.code = 'FILE_PULL_FAILED';
        throw err;
      }
      fs.writeFileSync(hostFile, res.stdout, { mode: 0o600 });
      const sha256 = crypto.createHash('sha256').update(res.stdout).digest('hex');
      const payload = {
        ok: true,
        op,
        remote_path: remote,
        host_path: hostFile,
        bytes: res.stdout.length,
        sha256,
        duration_ms: Date.now() - startedAt,
      };
      appendAuditEvent(this.auditPath, { tool: 'phone_file', op, remote_path: remote, bytes: payload.bytes, ok: true });
      return { payload, isError: false };
    }

    if (op === 'push_from_host') {
      const remote = normalizeAndroidPath(args.path);
      const hostFile = this.resolveSafeHostXferPath(args.host_filename);
      if (!fs.existsSync(hostFile)) {
        const err = new Error(`Host transfer file not found: ${hostFile}`);
        err.code = 'FILE_NOT_FOUND';
        throw err;
      }
      const stat = fs.statSync(hostFile);
      if (!stat.isFile() || stat.size > 25 * 1024 * 1024) {
        const err = new Error('Host transfer file must be a regular file <= 25 MiB');
        err.code = 'PAYLOAD_TOO_LARGE';
        throw err;
      }
      const data = fs.readFileSync(hostFile);
      const parent = path.posix.dirname(remote);
      const res = await this.transport.execText(`mkdir -p ${shellQuote(parent)} && cat > ${shellQuote(remote)}`, {
        stdin: data,
        timeoutMs: 30_000,
      });
      const sha256 = crypto.createHash('sha256').update(data).digest('hex');
      const payload = {
        ok: res.exitCode === 0,
        op,
        host_path: hostFile,
        remote_path: remote,
        bytes: data.length,
        sha256,
        duration_ms: Date.now() - startedAt,
      };
      appendAuditEvent(this.auditPath, { tool: 'phone_file', op, remote_path: remote, bytes: payload.bytes, ok: payload.ok });
      return { payload, isError: !payload.ok };
    }

    const err = new Error(`Unsupported file op: ${op}`);
    err.code = 'INVALID_ARGS';
    throw err;
  }

  shutdown() {
    this.sessions.shutdown();
    this.transport.closeControlMaster();
  }
}
