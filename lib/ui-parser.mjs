function decodeXmlEntities(input) {
  if (!input) return '';
  return String(input)
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/&#(\d+);/g, (_m, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, h) => String.fromCodePoint(parseInt(h, 16)));
}

function parseBounds(raw) {
  const match = /^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$/.exec(String(raw || '').trim());
  if (!match) return null;
  const x1 = Number(match[1]);
  const y1 = Number(match[2]);
  const x2 = Number(match[3]);
  const y2 = Number(match[4]);
  if (x2 <= x1 || y2 <= y1) return null;
  return {
    x1,
    y1,
    x2,
    y2,
    cx: Math.round((x1 + x2) / 2),
    cy: Math.round((y1 + y2) / 2),
    w: x2 - x1,
    h: y2 - y1,
  };
}

function parseAttrs(attrText) {
  const attrs = {};
  const attrRe = /([A-Za-z0-9_:-]+)="([^"]*)"/g;
  let match;
  while ((match = attrRe.exec(attrText)) !== null) {
    attrs[match[1]] = decodeXmlEntities(match[2]);
  }
  return attrs;
}

export function parseUiHierarchyXml(xml, options = {}) {
  const screenWidth = Math.max(1, Number(options.screenWidth || 1080));
  const screenHeight = Math.max(1, Number(options.screenHeight || 1920));
  const maxElements = Math.min(200, Math.max(10, Number(options.maxElements || 80)));

  if (!xml || typeof xml !== 'string') {
    return { total_nodes: 0, returned_elements: 0, truncated: false, elements: [] };
  }

  const nodeRe = /<node\s+([^>]+?)\/?>(?:\s*<\/node>)?/g;
  let totalNodes = 0;
  const elements = [];
  let match;

  while ((match = nodeRe.exec(xml)) !== null) {
    totalNodes += 1;
    const attrs = parseAttrs(match[1]);
    const bounds = parseBounds(attrs.bounds);
    if (!bounds) continue;

    const text = (attrs.text || '').trim();
    const desc = (attrs['content-desc'] || '').trim();
    const resId = (attrs['resource-id'] || '').trim();
    const className = (attrs.class || '').trim();
    const shortClass = className.includes('.') ? className.slice(className.lastIndexOf('.') + 1) : className;
    const clickable = attrs.clickable === 'true';
    const longClickable = attrs['long-clickable'] === 'true';
    const scrollable = attrs.scrollable === 'true';
    const checkable = attrs.checkable === 'true';
    const checked = attrs.checked === 'true';
    const focused = attrs.focused === 'true';
    const enabled = attrs.enabled !== 'false';
    const editable = /EditText|AutoCompleteTextView/i.test(shortClass);

    const interesting =
      text.length > 0 ||
      desc.length > 0 ||
      clickable ||
      longClickable ||
      scrollable ||
      checkable ||
      focused ||
      editable;

    if (!interesting) continue;

    const item = {
      i: elements.length,
      center: [bounds.cx, bounds.cy],
      norm1000: [
        Math.min(1000, Math.max(0, Math.round((bounds.cx / screenWidth) * 1000))),
        Math.min(1000, Math.max(0, Math.round((bounds.cy / screenHeight) * 1000))),
      ],
      bounds: [bounds.x1, bounds.y1, bounds.x2, bounds.y2],
    };

    if (text) item.text = text.length > 160 ? `${text.slice(0, 157)}...` : text;
    if (desc && desc !== text) item.desc = desc.length > 160 ? `${desc.slice(0, 157)}...` : desc;
    if (resId) item.id = resId.includes(':id/') ? resId.slice(resId.indexOf(':id/') + 4) : resId;
    if (shortClass) item.cls = shortClass;

    const flags = [];
    if (clickable) flags.push('click');
    if (longClickable) flags.push('long');
    if (editable) flags.push('edit');
    if (scrollable) flags.push('scroll');
    if (checkable) flags.push(checked ? 'checked' : 'checkable');
    if (focused) flags.push('focused');
    if (!enabled) flags.push('disabled');
    if (flags.length > 0) item.flags = flags;

    elements.push(item);
  }

  const truncated = elements.length > maxElements;
  const sliced = truncated ? elements.slice(0, maxElements) : elements;

  return {
    total_nodes: totalNodes,
    total_interactive: elements.length,
    returned_elements: sliced.length,
    truncated,
    elements: sliced,
  };
}

export function findElementCenter(elements, selector) {
  if (!Array.isArray(elements) || !selector) return null;
  const wantText = typeof selector.element_text === 'string' ? selector.element_text.trim().toLowerCase() : '';
  const wantDesc = typeof selector.element_desc === 'string' ? selector.element_desc.trim().toLowerCase() : '';
  const wantId = typeof selector.element_id === 'string' ? selector.element_id.trim().toLowerCase() : '';
  const wantIndex = Number.isInteger(selector.element_index) ? selector.element_index : null;

  if (wantIndex !== null) {
    const exact = elements.find((el) => el.i === wantIndex);
    return exact || null;
  }

  let best = null;
  for (const el of elements) {
    const t = String(el.text || '').toLowerCase();
    const d = String(el.desc || '').toLowerCase();
    const id = String(el.id || '').toLowerCase();

    if (wantId && id === wantId) return el;
    if (wantText && (t === wantText || d === wantText)) return el;
    if (wantDesc && d === wantDesc) return el;

    if (!best) {
      if (wantId && id.includes(wantId)) best = el;
      else if (wantText && (t.includes(wantText) || d.includes(wantText))) best = el;
      else if (wantDesc && d.includes(wantDesc)) best = el;
    }
  }
  return best;
}
