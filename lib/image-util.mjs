import { spawn } from 'node:child_process';

const PIL_SCRIPT = `
import io, json, sys
from PIL import Image

fmt = sys.argv[1].lower()
max_dim = int(sys.argv[2])
quality = int(sys.argv[3])
raw = sys.stdin.buffer.read()
img = Image.open(io.BytesIO(raw))
raw_w, raw_h = img.size
scale = 1.0
if max_dim > 0 and max(raw_w, raw_h) > max_dim:
    scale = max_dim / float(max(raw_w, raw_h))
    new_w = max(1, int(round(raw_w * scale)))
    new_h = max(1, int(round(raw_h * scale)))
    img = img.resize((new_w, new_h), Image.Resampling.LANCZOS)
out = io.BytesIO()
if fmt == "webp":
    if img.mode not in ("RGB", "RGBA"):
        img = img.convert("RGB")
    img.save(out, format="WEBP", quality=quality, method=4)
    mime = "image/webp"
elif fmt == "png":
    img.save(out, format="PNG", optimize=True)
    mime = "image/png"
else:
    if img.mode != "RGB":
        img = img.convert("RGB")
    img.save(out, format="JPEG", quality=quality, optimize=True)
    mime = "image/jpeg"
data = out.getvalue()
header = json.dumps({
    "raw_width": raw_w,
    "raw_height": raw_h,
    "width": img.size[0],
    "height": img.size[1],
    "mime_type": mime,
    "bytes": len(data),
})
sys.stdout.buffer.write(header.encode("utf-8") + b"\\n" + data)
`;

export function compressScreenshot(pngBuffer, options = {}) {
  const format = ['jpeg', 'webp', 'png'].includes(String(options.format || 'jpeg').toLowerCase())
    ? String(options.format || 'jpeg').toLowerCase()
    : 'jpeg';
  const maxDim = Math.min(1600, Math.max(320, Number(options.maxDim || 1024)));
  const quality = Math.min(95, Math.max(30, Number(options.quality || 72)));

  return new Promise((resolve, reject) => {
    const child = spawn('python3', ['-c', PIL_SCRIPT, format, String(maxDim), String(quality)], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const outChunks = [];
    const errChunks = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill('SIGKILL');
      reject(new Error('Image compression timed out'));
    }, 15_000);

    child.stdout.on('data', (chunk) => outChunks.push(chunk));
    child.stderr.on('data', (chunk) => errChunks.push(chunk));
    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code !== 0) {
        const stderr = Buffer.concat(errChunks).toString('utf8').trim();
        reject(new Error(`Image compression failed (exit ${code}): ${stderr}`));
        return;
      }
      const full = Buffer.concat(outChunks);
      const newlineIdx = full.indexOf(0x0a);
      if (newlineIdx < 0) {
        reject(new Error('Invalid compressed image payload'));
        return;
      }
      try {
        const meta = JSON.parse(full.subarray(0, newlineIdx).toString('utf8'));
        const imgBuf = full.subarray(newlineIdx + 1);
        resolve({
          ...meta,
          base64: imgBuf.toString('base64'),
        });
      } catch (err) {
        reject(err);
      }
    });

    child.stdin.on('error', () => {});
    child.stdin.end(pngBuffer);
  });
}
