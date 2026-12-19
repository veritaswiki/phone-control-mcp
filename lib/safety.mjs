const FATAL_COMMAND_RULES = [
  {
    code: 'FATAL_RM_ROOT_OR_PARTITION',
    reason: 'Destructive recursive removal of root or critical top-level Android partition is blocked',
    re: /\brm\b[^\n;&|]*(?:-[^\s]*r[^\s]*|--recursive)[^\n;&|]*\s+(?:\/(?:\s|$|\*|[;&|])|\/(?:system|vendor|product|odm|data|apex|boot|dev|proc|sys|etc|mnt|sdcard|storage)(?:\/?\*?(?:\s|$|[;&|])))/i,
  },
  {
    code: 'FATAL_RM_NO_PRESERVE_ROOT',
    reason: 'rm --no-preserve-root is blocked',
    re: /\brm\b[^\n;&|]*--no-preserve-root/i,
  },
  {
    code: 'FATAL_BLOCK_DEVICE_WRITE',
    reason: 'Direct write or wipe of raw block devices is blocked',
    re: /(?:\bdd\b[^\n;&|]*\bof=\/dev\/(?:block\/|sd|mmc|nvme|loop)|(?:>|>>)\s*\/dev\/block\/|\b(?:mkfs(?:\.[a-z0-9]+)?|mke2fs|wipefs|blkdiscard|flash_image|sgdisk|fdisk|parted)\b)/i,
  },
  {
    code: 'FATAL_BOOTLOADER_OR_FLASH',
    reason: 'Bootloader, recovery, EDL, or fastboot flashing commands are blocked',
    re: /(?:\breboot\b[^\n;&|]*\b(?:bootloader|recovery|edl|fastboot|download)\b|\bfastboot\b|\bsetprop\s+sys\.powerctl\s+reboot,(?:bootloader|recovery|edl|fastboot)\b)/i,
  },
  {
    code: 'FATAL_TRANSPORT_SUICIDE',
    reason: 'Stopping or deleting phone network or SSH daemon would permanently sever connectivity',
    re: /(?:\b(?:pkill|killall)\b[^\n;&|]*\b(?:tailscaled|[a-z]*dropbear|sshd)\b|\brm\b[^\n;&|]*\/data\/adb\/)/i,
  },
];

const POWER_COMMAND_RULE = {
  code: 'POWER_ACTION_REQUIRES_OPT_IN',
  reason: 'Device reboot or shutdown requires allow_power_action: true',
  re: /(?:\b(?:reboot|poweroff|halt|shutdown)\b|\bsvc\s+power\s+(?:reboot|shutdown)\b|\bsetprop\s+sys\.powerctl\b)/i,
};

const PROTECTED_DELETE_PATHS = new Set([
  '/',
  '/data',
  '/data/adb',
  '/data/data',
  '/data/user',
  '/system',
  '/vendor',
  '/product',
  '/sdcard',
  '/storage',
  '/storage/emulated',
  '/storage/emulated/0',
  '/etc',
  '/dev',
  '/proc',
  '/sys',
]);

export function checkShellSafety(script, options = {}) {
  const text = String(script || '');
  for (const rule of FATAL_COMMAND_RULES) {
    if (rule.re.test(text)) {
      return { allowed: false, code: rule.code, reason: rule.reason };
    }
  }
  if (!options.allowPowerAction && POWER_COMMAND_RULE.re.test(text)) {
    return { allowed: false, code: POWER_COMMAND_RULE.code, reason: POWER_COMMAND_RULE.reason };
  }
  return { allowed: true };
}

export function normalizeAndroidPath(rawPath) {
  const input = String(rawPath || '').trim();
  if (!input) {
    const err = new Error('path is required');
    err.code = 'INVALID_ARGS';
    throw err;
  }
  if (input.includes('\0') || input.includes('\n') || input.includes('\r')) {
    const err = new Error('path contains invalid control characters');
    err.code = 'INVALID_ARGS';
    throw err;
  }
  if (!input.startsWith('/')) {
    const err = new Error('path must be an absolute Android path starting with /');
    err.code = 'INVALID_ARGS';
    throw err;
  }
  const segments = [];
  for (const part of input.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') {
      segments.pop();
    } else {
      segments.push(part);
    }
  }
  return `/${segments.join('/')}`;
}

export function checkDeletePathSafety(rawPath) {
  const normalized = normalizeAndroidPath(rawPath);
  if (PROTECTED_DELETE_PATHS.has(normalized)) {
    return {
      allowed: false,
      code: 'FATAL_PROTECTED_PATH_DELETE',
      reason: `Deleting protected path ${normalized} is blocked`,
    };
  }
  if (normalized.startsWith("/data/adb/")) {
    return {
      allowed: false,
      code: 'FATAL_TRANSPORT_SUICIDE',
      reason: `Deleting transport file ${normalized} is blocked`,
    };
  }
  return { allowed: true, normalized };
}
