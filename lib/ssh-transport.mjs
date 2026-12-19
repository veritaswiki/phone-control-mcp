import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { ensurePrivateDir } from './audit.mjs';
import { redactText, stripAnsi, truncateRedacted } from './redact.mjs';

export function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

export class SshTransport {
  constructor(options = {}) {
    this.sshHost = String(options.sshHost ?? process.env.PHONE_SSH_HOST ?? '').trim();
    if (!/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/.test(this.sshHost)) {
      throw new Error('Set PHONE_SSH_HOST to an SSH config alias');
    }
    this.sshBin = String(options.sshBin || 'ssh');
    this.runtimeDir =
      options.runtimeDir || path.join(os.homedir(), '.cache', 'phone-control-mcp');
    this.controlPath = path.join(this.runtimeDir, 'cm-%C');
    ensurePrivateDir(this.runtimeDir);
    this.connectTimeoutSec = Number(options.connectTimeoutSec || 8);
    this.controlPersistSec = Number(options.controlPersistSec || 600);
  }

  baseSshArgs(extra = []) {
    return [
      '-o',
      'BatchMode=yes',
      '-o', 'StrictHostKeyChecking=yes',
      '-o', 'ForwardAgent=no',
      '-o', 'ClearAllForwardings=yes',
      '-o',
      `ConnectTimeout=${this.connectTimeoutSec}`,
      '-o',
      'ServerAliveInterval=15',
      '-o',
      'ServerAliveCountMax=3',
      '-o',
      'ControlMaster=auto',
      '-o',
      `ControlPath=${this.controlPath}`,
      '-o',
      `ControlPersist=${this.controlPersistSec}`,
      ...extra,
      this.sshHost,
    ];
  }

  execBuffer(remoteCmd, options = {}) {
    const timeoutMs = Math.min(300_000, Math.max(1000, Number(options.timeoutMs || 30_000)));
    const maxBytes = Number(options.maxBytes || 20 * 1024 * 1024);
    const stdinBuf = options.stdin !== undefined ? Buffer.from(options.stdin) : null;

    return new Promise((resolve, reject) => {
      const args = [...this.baseSshArgs(['-T']), remoteCmd];
      const child = spawn(this.sshBin, args, { stdio: ['pipe', 'pipe', 'pipe'] });
      const outChunks = [];
      const errChunks = [];
      let outBytes = 0;
      let errBytes = 0;
      let settled = false;
      let timedOut = false;

      const timer = setTimeout(() => {
        if (settled) return;
        timedOut = true;
        child.kill('SIGKILL');
      }, timeoutMs);

      child.stdout.on('data', (chunk) => {
        outBytes += chunk.length;
        if (outBytes <= maxBytes) {
          outChunks.push(chunk);
        }
      });

      child.stderr.on('data', (chunk) => {
        errBytes += chunk.length;
        if (errBytes <= 2 * 1024 * 1024) {
          errChunks.push(chunk);
        }
      });

      child.on('error', (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      });

      child.on('close', (code, signal) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (timedOut) {
          const err = new Error(`SSH command timed out after ${timeoutMs}ms`);
          err.code = 'SSH_TIMEOUT';
          reject(err);
          return;
        }
        resolve({
          exitCode: code ?? (signal ? 128 : 1),
          signal: signal || null,
          stdout: Buffer.concat(outChunks),
          stderr: Buffer.concat(errChunks),
          truncated: outBytes > maxBytes,
        });
      });

      child.stdin.on('error', () => {});
      if (stdinBuf !== null) {
        child.stdin.end(stdinBuf);
      } else {
        child.stdin.end();
      }
    });
  }

  async execText(remoteCmd, options = {}) {
    const res = await this.execBuffer(remoteCmd, options);
    return {
      exitCode: res.exitCode,
      signal: res.signal,
      stdout: res.stdout.toString('utf8'),
      stderr: res.stderr.toString('utf8'),
      truncated: res.truncated,
    };
  }

  async checkControlMaster() {
    return new Promise((resolve) => {
      const child = spawn(
        this.sshBin,
        ['-O', 'check', '-o', `ControlPath=${this.controlPath}`, this.sshHost],
        { stdio: ['ignore', 'ignore', 'pipe'] },
      );
      child.on('error', () => resolve(false));
      child.on('close', (code) => resolve(code === 0));
    });
  }

  closeControlMaster() {
    try {
      spawn(this.sshBin, ['-O', 'exit', '-o', `ControlPath=${this.controlPath}`, this.sshHost], {
        stdio: 'ignore',
      }).unref();
    } catch {}
  }
}

export class PersistentPhoneSessionManager {
  constructor(transport, options = {}) {
    this.transport = transport;
    this.sessions = new Map();
    this.bgJobs = new Map();
    this.idleTtlMs = Number(options.idleTtlMs || 30 * 60 * 1000);
    this.maxSessions = Number(options.maxSessions || 6);
    this.sweeper = setInterval(() => this.sweepIdle(), 60_000);
    if (typeof this.sweeper.unref === 'function') this.sweeper.unref();
  }

  sanitizeSessionId(raw) {
    const id = String(raw || 'default').trim();
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(id)) {
      const err = new Error('session_id must match /^[A-Za-z0-9_.-]{1,64}$/');
      err.code = 'INVALID_ARGS';
      throw err;
    }
    return id;
  }

  spawnShellProcess(sessionId, initialCwd = '/data/local/tmp') {
    const args = [...this.transport.baseSshArgs(['-T']), '/system/bin/sh'];
    const child = spawn(this.transport.sshBin, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    const session = {
      id: sessionId,
      child,
      cwd: initialCwd,
      createdAt: Date.now(),
      lastUsedAt: Date.now(),
      queue: Promise.resolve(),
      closed: false,
      activeRun: null,
      buffer: '',
      listeners: new Set(),
    };

    const onChunk = (chunk) => {
      const text = chunk.toString('utf8');
      if (session.activeRun) {
        session.activeRun.onData(text);
      }
    };

    child.stdout.on('data', onChunk);
    child.stderr.on('data', onChunk);
    child.on('close', (code, signal) => {
      session.closed = true;
      if (session.activeRun) {
        session.activeRun.onClose(code, signal);
      }
      if (this.sessions.get(sessionId) === session) {
        this.sessions.delete(sessionId);
      }
    });
    child.on('error', (err) => {
      session.closed = true;
      if (session.activeRun) {
        session.activeRun.onError(err);
      }
      if (this.sessions.get(sessionId) === session) {
        this.sessions.delete(sessionId);
      }
    });

    child.stdin.write(`cd ${shellQuote(initialCwd)} 2>/dev/null || cd /\n`);
    return session;
  }

  getOrCreateSession(sessionId, opts = {}) {
    let existing = this.sessions.get(sessionId);
    if (opts.reset && existing) {
      this.closeSession(sessionId);
      existing = null;
    }
    if (existing && !existing.closed && existing.child.exitCode === null) {
      existing.lastUsedAt = Date.now();
      return existing;
    }
    if (this.sessions.size >= this.maxSessions) {
      let oldestId = null;
      let oldestAt = Infinity;
      for (const [k, s] of this.sessions.entries()) {
        if (!s.activeRun && s.lastUsedAt < oldestAt) {
          oldestAt = s.lastUsedAt;
          oldestId = k;
        }
      }
      if (oldestId) this.closeSession(oldestId);
    }
    const lastCwd = existing?.cwd || opts.cwd || '/data/local/tmp';
    const created = this.spawnShellProcess(sessionId, lastCwd);
    this.sessions.set(sessionId, created);
    return created;
  }

  closeSession(sessionId) {
    const id = this.sanitizeSessionId(sessionId);
    const session = this.sessions.get(id);
    if (!session) return { ok: true, session_id: id, closed: false };
    session.closed = true;
    this.sessions.delete(id);
    try {
      session.child.stdin.end();
    } catch {}
    try {
      session.child.kill('SIGKILL');
    } catch {}
    return { ok: true, session_id: id, closed: true };
  }

  sweepIdle() {
    const now = Date.now();
    for (const [id, s] of this.sessions.entries()) {
      if (!s.activeRun && now - s.lastUsedAt > this.idleTtlMs) {
        this.closeSession(id);
      }
    }
    for (const [execId, job] of this.bgJobs.entries()) {
      if (job.status !== 'running' && now - job.updatedAt > this.idleTtlMs) {
        this.bgJobs.delete(execId);
      }
    }
  }

  async runInSession(sessionId, script, options = {}) {
    const id = this.sanitizeSessionId(sessionId);
    const timeoutMs = Math.min(300_000, Math.max(1000, Number(options.timeoutMs || 60_000)));
    const maxOutputChars = Math.min(64_000, Math.max(1000, Number(options.maxOutputChars || 24_000)));
    const execId = crypto.randomBytes(6).toString('hex');
    const session = this.getOrCreateSession(id, {
      reset: Boolean(options.resetSession),
      cwd: options.cwd,
    });

    const runTask = async () => {
      const activeSession = this.getOrCreateSession(id, { cwd: options.cwd });
      activeSession.lastUsedAt = Date.now();
      const startedAt = Date.now();
      const sentinel = `__PMCP_DONE_${execId}__`;
      const tmpScript = `/data/local/tmp/.pmcp_run_${execId}.sh`;
      const scriptB64 = Buffer.from(`${String(script || '')}\n`, 'utf8').toString('base64');

      const lines = [];
      if (options.cwd) {
        lines.push(`cd ${shellQuote(options.cwd)}`);
      }
      lines.push(
        `(umask 077; printf '%s' ${shellQuote(scriptB64)} | base64 -d > ${tmpScript}) && . ${tmpScript}; __pmcp_rc=$?; rm -f ${tmpScript}; printf '\\n%s:%s:%s\\n' ${shellQuote(sentinel)} "$__pmcp_rc" "$(pwd)"`,
      );
      const commandWire = `${lines.join('\n')}\n`;

      return new Promise((resolve) => {
        let collected = '';
        let finished = false;
        const sentinelRe = new RegExp(`(?:^|\\r?\\n)${sentinel}:(\\d+):([^\\r\\n]*)\\r?\\n`);

        const finalize = (exitCode, cwdAfter, timedOut = false, eof = false) => {
          if (finished) return;
          finished = true;
          clearTimeout(timer);
          activeSession.activeRun = null;
          activeSession.lastUsedAt = Date.now();
          if (cwdAfter) activeSession.cwd = cwdAfter;
          const durationMs = Date.now() - startedAt;
          const { text, truncated, totalChars } = truncateRedacted(collected, maxOutputChars);
          resolve({
            ok: !timedOut && !eof && exitCode === 0,
            exec_id: execId,
            session_id: id,
            status: timedOut ? 'timeout' : eof ? 'session_restarted' : exitCode === 0 ? 'completed' : 'failed',
            exit_code: exitCode,
            cwd: activeSession.cwd,
            duration_ms: durationMs,
            output: text,
            output_truncated: truncated,
            total_output_chars: totalChars,
          });
        };

        const timer = setTimeout(() => {
          this.closeSession(id);
          finalize(124, activeSession.cwd, true, false);
        }, timeoutMs);

        activeSession.activeRun = {
          onData: (chunk) => {
            collected += chunk;
            const match = sentinelRe.exec(collected);
            if (match) {
              const before = collected.slice(0, match.index);
              collected = before;
              const rc = Number(match[1]);
              const nextCwd = match[2].trim() || activeSession.cwd;
              finalize(rc, nextCwd, false, false);
            } else if (typeof options.onProgress === 'function') {
              const tail = stripAnsi(collected).trim().split('\n').slice(-1)[0] || '';
              if (tail) options.onProgress(tail.slice(0, 140));
            }
          },
          onClose: (code) => {
            finalize(code ?? 1, activeSession.cwd, false, true);
          },
          onError: (err) => {
            collected += `\n${err.message}`;
            finalize(1, activeSession.cwd, false, true);
          },
        };

        try {
          activeSession.child.stdin.write(commandWire);
        } catch (err) {
          collected += `\n${err.message}`;
          finalize(1, activeSession.cwd, false, true);
        }
      });
    };

    const next = session.queue.then(runTask, runTask);
    session.queue = next.then(
      () => {},
      () => {},
    );
    return next;
  }

  startBackgroundJob(sessionId, script, options = {}) {
    const id = this.sanitizeSessionId(sessionId);
    const execId = crypto.randomBytes(6).toString('hex');
    const startedAt = Date.now();
    const cwd = options.cwd || this.sessions.get(id)?.cwd || '/data/local/tmp';
    const timeoutMs = Math.min(600_000, Math.max(1000, Number(options.timeoutMs || 180_000)));
    const remoteScript = `/data/local/tmp/.pmcp_bg_${execId}.sh`;
    const scriptB64 = Buffer.from(`${String(script || '')}\n`, 'utf8').toString('base64');
    const cmd = `cd ${shellQuote(cwd)} 2>/dev/null || cd /; umask 077; printf '%s' ${shellQuote(scriptB64)} | base64 -d > ${remoteScript} && /system/bin/sh ${remoteScript}; __rc=$?; rm -f ${remoteScript}; exit $__rc`;

    const child = spawn(this.transport.sshBin, [...this.transport.baseSshArgs(['-T']), cmd], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const job = {
      exec_id: execId,
      session_id: id,
      cwd,
      status: 'running',
      exit_code: null,
      startedAt,
      updatedAt: startedAt,
      output: '',
      child,
      doneResolvers: [],
    };

    const timer = setTimeout(() => {
      if (job.status === 'running') {
        job.status = 'timeout';
        job.exit_code = 124;
        try {
          child.kill('SIGKILL');
        } catch {}
      }
    }, timeoutMs);

    const onData = (chunk) => {
      job.output += chunk.toString('utf8');
      job.updatedAt = Date.now();
      if (job.output.length > 2 * 1024 * 1024) {
        job.output = job.output.slice(-1024 * 1024);
      }
    };

    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    child.on('close', (code) => {
      clearTimeout(timer);
      if (job.status === 'running') {
        job.exit_code = code ?? 1;
        job.status = job.exit_code === 0 ? 'completed' : 'failed';
      }
      job.updatedAt = Date.now();
      const waiters = job.doneResolvers.splice(0);
      for (const fn of waiters) fn();
    });

    this.bgJobs.set(execId, job);
    return job;
  }

  async waitBackgroundJob(execId, options = {}) {
    const job = this.bgJobs.get(String(execId || '').trim());
    if (!job) {
      const err = new Error(`Unknown exec_id: ${execId}`);
      err.code = 'EXEC_NOT_FOUND';
      throw err;
    }
    const waitMs = Math.min(45_000, Math.max(0, Number(options.waitMs ?? 10_000)));
    const tailLines = Math.min(2000, Math.max(1, Number(options.tailLines || 200)));
    const maxOutputChars = Math.min(64_000, Math.max(1000, Number(options.maxOutputChars || 24_000)));

    if (job.status === 'running' && waitMs > 0) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, waitMs);
        const onDone = () => {
          clearTimeout(timer);
          resolve();
        };
        job.doneResolvers.push(onDone);
      });
    }

    const lines = redactText(stripAnsi(job.output)).split('\n');
    const tailed = lines.slice(-tailLines).join('\n');
    const { text, truncated, totalChars } = truncateRedacted(tailed, maxOutputChars);

    return {
      ok: job.status === 'completed' || job.status === 'running',
      exec_id: job.exec_id,
      session_id: job.session_id,
      status: job.status,
      exit_code: job.exit_code,
      cwd: job.cwd,
      duration_ms: (job.status === 'running' ? Date.now() : job.updatedAt) - job.startedAt,
      output: text,
      output_truncated: truncated,
      total_output_chars: totalChars,
    };
  }

  killBackgroundJob(execId) {
    const job = this.bgJobs.get(String(execId || '').trim());
    if (!job) {
      const err = new Error(`Unknown exec_id: ${execId}`);
      err.code = 'EXEC_NOT_FOUND';
      throw err;
    }
    if (job.status === 'running') {
      job.status = 'killed';
      job.exit_code = 137;
      try {
        job.child.kill('SIGKILL');
      } catch {}
    }
    return {
      ok: true,
      exec_id: job.exec_id,
      status: job.status,
      exit_code: job.exit_code,
    };
  }

  getStats() {
    return {
      active_sessions: this.sessions.size,
      session_ids: Array.from(this.sessions.keys()),
      tracked_bg_jobs: this.bgJobs.size,
    };
  }

  shutdown() {
    clearInterval(this.sweeper);
    for (const id of Array.from(this.sessions.keys())) {
      this.closeSession(id);
    }
    for (const job of this.bgJobs.values()) {
      if (job.status === 'running') {
        try {
          job.child.kill('SIGKILL');
        } catch {}
      }
    }
    this.bgJobs.clear();
  }
}
