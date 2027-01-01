/**
 * Page helpers, added to a tab only when a run works on it (never on the sites you browse by yourself).
 * They find elements the way a person would (by what they say), and act on them with real page events.
 * The check of a run's own app (server/src/engine/app-check.ts) uses the same file in its own browser.
 */
globalThis.__neurosploit6 ||= (() => {
  const refs = new Map(); // ref → WeakRef(element)
  const known = new WeakMap(); // element → ref
  let next = 1;

  const INTERACTIVE = 'a[href],button,input:not([type=hidden]),textarea,select,summary,[role=button],[role=link],[role=menuitem],[role=tab],[role=checkbox],[role=radio],[role=switch],[role=option],[role=combobox],[role=textbox],[contenteditable=""],[contenteditable=true],[onclick]';
  const clean = (s) => String(s || '').replace(/\s+/g, ' ').trim();

  /** Elements matching a selector, inside open shadow roots too. */
  function deep(selector, root = document, out = []) {
    out.push(...root.querySelectorAll(selector));
    for (const el of root.querySelectorAll('*')) if (el.shadowRoot) deep(selector, el.shadowRoot, out);
    return out;
  }
  function visible(el) {
    const r = el.getBoundingClientRect?.();
    if (!r || (!r.width && !r.height)) return false;
    const s = getComputedStyle(el);
    return s.visibility !== 'hidden' && s.display !== 'none';
  }
  /** What the element is called on screen. */
  function name(el) {
    const by = el.getAttribute?.('aria-labelledby');
    const label = el.getAttribute?.('aria-label') || (by && by.split(/\s+/).map((i) => document.getElementById(i)?.innerText || '').join(' ')) || (el.labels?.length ? [...el.labels].map((l) => l.innerText).join(' ') : '');
    if (clean(label)) return clean(label);
    if (el.tagName === 'INPUT') return clean(['submit', 'button', 'reset'].includes(el.type) ? el.value : el.placeholder || el.name || el.title);
    if (el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') return clean(el.placeholder || el.name || el.title);
    return clean(el.innerText || el.textContent || el.title || el.querySelector?.('img[alt]')?.alt || el.querySelector?.('svg title')?.textContent);
  }
  const role = (el) => el.getAttribute?.('role') || { A: 'link', BUTTON: 'button', SELECT: 'select', TEXTAREA: 'textbox', SUMMARY: 'button' }[el.tagName] || (el.tagName === 'INPUT' ? ({ checkbox: 'checkbox', radio: 'radio', submit: 'button', button: 'button', reset: 'button', file: 'file' }[el.type] || 'textbox') : el.isContentEditable ? 'textbox' : 'element');
  const secret = (el) => (el.type === 'password' ? 'password' : /^cc-|card.?num|cardnumber|cvc|cvv|security.?code/i.test(`${el.autocomplete || ''} ${el.name || ''} ${el.id || ''}`) ? 'card' : '');
  function refOf(el) {
    let r = known.get(el);
    if (!r) known.set(el, (r = 'e' + next++)), refs.set(r, new WeakRef(el));
    return r;
  }
  function info(el) {
    const o = { ref: refOf(el), role: role(el), name: name(el).slice(0, 160) };
    if (el.tagName === 'A' && el.href) o.url = el.href.slice(0, 300);
    if (['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName)) {
      if (['checkbox', 'radio'].includes(el.type)) o.checked = el.checked;
      else if (el.tagName === 'SELECT') Object.assign(o, { value: clean(el.selectedOptions[0]?.text), options: [...el.options].slice(0, 40).map((x) => clean(x.text)) });
      else if (el.value && !secret(el)) o.value = String(el.value).slice(0, 160);
      if (el.type && el.tagName === 'INPUT') o.type = el.type;
      if (el.required) o.required = true;
    }
    if (el.disabled || el.getAttribute?.('aria-disabled') === 'true') o.disabled = true;
    return o;
  }

  const missing = (text) => Object.assign(new Error(text), { missing: true });

  /** The element a command names: a ref from `elements`, a CSS selector, or the text it shows. */
  function resolve({ ref, selector, target, x, y }) {
    if (x != null && y != null && !ref && !selector && !target) {
      const el = at(Number(x), Number(y));
      if (!el) throw new Error(`Nothing at ${x}, ${y}: the page shows ${innerWidth}×${innerHeight}`);
      return el;
    }
    if (ref) {
      const el = refs.get(String(ref))?.deref();
      if (!el?.isConnected) throw missing(`Element ${ref} is no longer on the page: list the elements again`);
      return el;
    }
    if (selector) {
      let found;
      try { found = deep(selector); } catch { throw new Error(`"${selector}" is not a valid CSS selector`); }
      if (!found.length) throw missing(`No element matches "${selector}"`);
      return found.find(visible) || found[0];
    }
    if (target) {
      const q = clean(target).toLowerCase();
      const all = deep(INTERACTIVE).filter(visible).map((el) => [el, name(el).toLowerCase()]);
      const hits = [all.filter(([, n]) => n === q), all.filter(([, n]) => n.startsWith(q)), all.filter(([, n]) => n.includes(q))].find((l) => l.length) || [];
      if (!hits.length) throw missing(`Nothing on the page is called "${target}". Use elements to see what is there.`);
      if (hits.length > 1 && hits.some(([, n]) => n !== hits[0][1])) throw new Error(`Several things match "${target}": ${hits.slice(0, 6).map(([el, n]) => `${refOf(el)} "${n.slice(0, 50)}"`).join(', ')}. Use one of these refs.`);
      return hits[0][0];
    }
    throw new Error('Say which element: ref (from elements), target (the text it shows) or selector');
  }

  /** What is at a point of the visible page, inside open shadow roots too. */
  function at(x, y) {
    let el = document.elementFromPoint(x, y);
    while (el?.shadowRoot) {
      const inner = el.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === el) break;
      el = inner;
    }
    return el;
  }

  // The run's own mouse pointer, so the person sees where it works. It is not part of the page: clicks pass through it.
  let pointer = null;
  let fade = 0;
  function show(x, y, pressing) {
    if (!pointer?.host.isConnected) {
      const host = document.createElement('div');
      host.setAttribute('aria-hidden', 'true');
      host.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:none';
      const root = host.attachShadow({ mode: 'closed' });
      const frame = document.createElement('div');
      frame.style.cssText = 'position:absolute;inset:0;box-shadow:inset 0 0 0 3px #b79cff,inset 0 0 28px rgba(183,156,255,.45);transition:opacity .4s';
      const arrow = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      arrow.setAttribute('viewBox', '0 0 24 24');
      arrow.style.cssText = 'position:absolute;left:0;top:0;width:26px;height:26px;transition:transform .22s ease-out,opacity .4s;filter:drop-shadow(0 2px 4px rgba(0,0,0,.45))';
      const shape = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      for (const [k, v] of Object.entries({ d: 'M3 2l7 18 2.6-7.4L20 10z', fill: '#b79cff', stroke: '#fff', 'stroke-width': '1.5', 'stroke-linejoin': 'round' })) shape.setAttribute(k, v);
      arrow.append(shape);
      root.append(frame, arrow);
      document.documentElement.append(host);
      pointer = { host, frame, arrow, root };
    }
    pointer.frame.style.opacity = pointer.arrow.style.opacity = '1';
    pointer.arrow.style.transform = `translate(${x - 3}px,${y - 2}px)`;
    if (pressing) {
      const ring = document.createElement('div');
      ring.style.cssText = `position:absolute;left:${x - 16}px;top:${y - 16}px;width:32px;height:32px;border-radius:50%;border:2px solid #b79cff;box-sizing:border-box`;
      pointer.root.append(ring);
      ring.animate([{ transform: 'scale(.3)', opacity: 1 }, { transform: 'scale(1.5)', opacity: 0 }], { duration: 450 }).onfinish = () => ring.remove();
    }
    clearTimeout(fade);
    fade = setTimeout(() => { if (pointer) pointer.frame.style.opacity = pointer.arrow.style.opacity = '0'; }, 6000);
  }
  const center = (el) => { const r = el.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; };

  /** The thing a click would really press (a label or icon inside a button counts as the button). */
  const pressed = (el) => el.closest?.(INTERACTIVE) || el;

  let recording = null;
  const stopRecording = () => { recording?.(); recording = null; };

  const page = () => ({ title: document.title, url: location.href });
  const api = {
    elements({ text = '', limit = 150 }) {
      const q = clean(text).toLowerCase();
      const list = deep(INTERACTIVE).filter(visible).map(info).filter((o) => (o.name || o.role === 'textbox') && (!q || `${o.name} ${o.role}`.toLowerCase().includes(q)));
      return { ...page(), count: list.length, elements: list.slice(0, Math.min(400, Number(limit) || 150)) };
    },
    /** What an action would touch, for the person's rules on sending, paying and deleting. */
    describe(a) {
      let el;
      try { el = pressed(a.ref || a.selector || a.target || a.x != null ? resolve(a) : document.activeElement || document.body); } catch (e) { return { ...page(), missing: !!e.missing, why: e.message }; }
      // Another site's frame: what is inside cannot be read from here.
      if (/^I?FRAME$/.test(el.tagName)) return { ...page(), name: clean(el.title || el.name).slice(0, 200), role: 'frame', opaque: true };
      const form = el.form || el.closest?.('form');
      const button = form && [...form.querySelectorAll('button:not([type=button]):not([type=reset]),input[type=submit],input[type=image]')][0];
      return { ...page(), name: name(el).slice(0, 200), role: role(el), secret: secret(el), submits: !!form && (el === button || el.type === 'submit' || (el.tagName === 'BUTTON' && !el.type)), formButton: button ? name(button).slice(0, 200) : '' };
    },
    /** Where to put the mouse for an element or point; scrolls there and shows the pointer. */
    point(a) {
      let el = null;
      let [x, y] = [Number(a.x), Number(a.y)];
      if (a.ref || a.selector || a.target) {
        el = resolve(a);
        el.scrollIntoView?.({ block: 'center', inline: 'nearest', behavior: 'instant' });
        [x, y] = center(el);
      } else if (!Number.isFinite(x) || !Number.isFinite(y)) throw new Error('Say where: x and y, ref, target or selector');
      else el = resolve(a);
      show(x, y, a.pressing);
      // Something else on top of it (a cookie notice, a dialog) would take the click.
      const top = at(x, y);
      const covered = top && el !== top && !el.contains(top) && !top.contains(el) && top.getRootNode() === el.getRootNode() ? name(top).slice(0, 80) || top.tagName.toLowerCase() : undefined;
      return { x, y, name: name(pressed(el)).slice(0, 120), role: role(pressed(el)), ...(covered ? { covered } : {}), ...page() };
    },
    /** A drag done with page events, when the real mouse is not available. */
    drag_events({ from, to }) {
      const el = at(from.x, from.y);
      const fire = (target, t, p) => target?.dispatchEvent(new (t.startsWith('pointer') ? PointerEvent : MouseEvent)(t, { bubbles: true, cancelable: true, composed: true, view: window, clientX: p.x, clientY: p.y, buttons: 1, pointerType: 'mouse', isPrimary: true }));
      for (const t of ['pointerdown', 'mousedown']) fire(el, t, from);
      for (let i = 1; i <= 10; i++) {
        const p = { x: from.x + ((to.x - from.x) * i) / 10, y: from.y + ((to.y - from.y) * i) / 10 };
        for (const t of ['pointermove', 'mousemove']) fire(at(p.x, p.y) || el, t, p);
      }
      for (const t of ['pointerup', 'mouseup']) fire(at(to.x, to.y) || el, t, to);
      show(to.x, to.y);
      return { ok: true, ...page() };
    },
    /** Whether the focused thing can be typed in with page events. */
    focused() {
      const el = document.activeElement;
      return { ref: el && el !== document.body && (['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName) || el.isContentEditable) ? refOf(el) : null };
    },
    focus(a) {
      const el = resolve(a);
      el.scrollIntoView?.({ block: 'center', behavior: 'instant' });
      show(...center(el));
      el.focus?.({ preventScroll: true });
      return { ok: true };
    },
    viewport: () => ({ width: innerWidth, height: innerHeight, dpr: devicePixelRatio || 1, ...page() }),
    click(a) {
      const el = resolve(a);
      if (el.disabled) throw new Error(`"${name(el)}" is disabled`);
      if (a.x == null) el.scrollIntoView?.({ block: 'center', inline: 'nearest', behavior: 'instant' });
      const r = el.getBoundingClientRect();
      show(...(a.x == null ? center(el) : [Number(a.x), Number(a.y)]), true);
      const init = { bubbles: true, cancelable: true, composed: true, view: window, clientX: a.x ?? r.left + r.width / 2, clientY: a.y ?? r.top + r.height / 2, button: 0 };
      for (const t of ['pointerover', 'pointerdown', 'mousedown', 'pointerup', 'mouseup']) el.dispatchEvent(new (t.startsWith('pointer') ? PointerEvent : MouseEvent)(t, { ...init, pointerType: 'mouse', isPrimary: true }));
      el.focus?.({ preventScroll: true });
      // A link for a new tab is opened by the extension, in the background, unless the page handles the click itself.
      const link = el.closest?.('a[href]');
      let opens;
      const catching = (e) => { if (!e.defaultPrevented && /^https?:/.test(link.href)) e.preventDefault(), (opens = link.href); };
      const elsewhere = globalThis.chrome?.runtime?.id && link && link.target && !['_self', '_top', '_parent'].includes(link.target);
      if (elsewhere) addEventListener('click', catching);
      if (el.click) el.click();
      else el.dispatchEvent(new MouseEvent('click', init));
      if (elsewhere) removeEventListener('click', catching);
      return { ok: true, clicked: name(el).slice(0, 120) || el.tagName, ...(opens ? { opens } : {}), ...page() };
    },
    type(a) {
      const el = resolve(a);
      if (el.disabled || el.readOnly) throw new Error(`"${name(el)}" cannot be edited`);
      const value = String(a.text ?? '');
      el.scrollIntoView?.({ block: 'center', behavior: 'instant' });
      show(...center(el));
      el.focus?.({ preventScroll: true });
      const done = () => {
        el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
      };
      if (el.tagName === 'SELECT') {
        const q = clean(value).toLowerCase();
        const o = [...el.options].find((x) => x.value === value || clean(x.text).toLowerCase() === q) || [...el.options].find((x) => clean(x.text).toLowerCase().includes(q));
        if (!o) throw new Error(`No option "${value}". Options: ${[...el.options].slice(0, 30).map((x) => clean(x.text)).join(', ')}`);
        el.value = o.value;
        done();
        return { ok: true, selected: clean(o.text) };
      }
      if (['checkbox', 'radio'].includes(el.type)) {
        const want = !/^(false|off|no|0|)$/i.test(value.trim());
        if (el.checked !== want) el.click();
        return { ok: true, checked: el.checked };
      }
      if (el.type === 'file') throw new Error('This field takes a file: use attach_file');
      if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
        // The element's own setter, so frameworks that track the value (React) notice.
        const proto = el.tagName === 'INPUT' ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
        Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, (a.clear ? '' : el.value) + value);
        done();
        return { ok: true, value: secret(el) ? '(hidden)' : el.value.slice(0, 300) };
      }
      if (el.isContentEditable) {
        const s = getSelection();
        s.selectAllChildren(el);
        if (!a.clear) s.collapseToEnd();
        // Rich editors (mail, documents, chats) listen to this one.
        if (!document.execCommand('insertText', false, value)) {
          el.textContent = (a.clear ? '' : el.textContent) + value;
          done();
        }
        return { ok: true, value: clean(el.innerText).slice(0, 300) };
      }
      throw new Error(`"${name(el) || el.tagName}" is not something you can type in`);
    },
    /** Several fields at once, in order. Stops at the first one that does not work and says which were filled. */
    fill_form({ fields }) {
      const done = [];
      for (const f of Array.isArray(fields) ? fields : []) {
        try {
          const o = api.type({ ...f, text: f.value ?? f.text ?? '', clear: true });
          done.push({ field: f.target || f.ref || f.selector, ...o });
        } catch (e) {
          throw new Error(`${e.message} (${done.length} of ${fields.length} fields were filled: ${done.map((d) => d.field).join(', ') || 'none'})`);
        }
      }
      return { filled: done.length, fields: done, ...page() };
    },
    /** Put a file in a file field, or drop it on an upload area, as if the person had chosen it. */
    attach_file(a) {
      let el = a.ref || a.selector || a.target ? resolve(a) : deep('input[type=file]')[0];
      if (!el) throw missing('There is no file field on this page');
      // The visible button or label usually stands for a hidden file field.
      const field = el.type === 'file' ? el : el.control?.type === 'file' ? el.control : el.querySelector?.('input[type=file]') || el.closest?.('label,form')?.querySelector('input[type=file]');
      const bytes = Uint8Array.from(atob(a.data), (c) => c.charCodeAt(0));
      const dt = new DataTransfer();
      if (field?.multiple) for (const f of field.files) dt.items.add(f);
      dt.items.add(new File([bytes], a.name, { type: a.mime || 'application/octet-stream' }));
      if (field) {
        field.files = dt.files;
        field.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
        field.dispatchEvent(new Event('change', { bubbles: true }));
      } else for (const t of ['dragenter', 'dragover', 'drop']) el.dispatchEvent(new DragEvent(t, { bubbles: true, cancelable: true, composed: true, dataTransfer: dt }));
      return { ok: true, attached: a.name, bytes: bytes.length, into: field ? 'file field' : 'drop area', ...page() };
    },
    /** Repeated things as data: a table, or each `rows` element with its `fields` ("selector" or "selector@attribute"). */
    extract({ rows, fields, limit = 200 }) {
      const max = Math.min(1000, Number(limit) || 200);
      const text = (el) => clean(el?.innerText ?? el?.textContent).slice(0, 2000);
      if (rows) {
        let list;
        try { list = deep(rows); } catch { throw new Error(`"${rows}" is not a valid CSS selector`); }
        if (!list.length) throw missing(`No element matches "${rows}"`);
        const pick = (row, spec) => {
          const [, sel, attr] = String(spec).match(/^(.*?)(?:@([\w-]+))?$/s);
          const el = sel.trim() ? row.querySelector(sel) : row;
          return !el ? null : attr ? (['href', 'src'].includes(attr) ? el[attr] : el.getAttribute(attr)) : text(el);
        };
        const items = list.slice(0, max).map((row) => (fields && Object.keys(fields).length ? Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, pick(row, v)])) : { text: text(row), url: (row.matches('a') ? row : row.querySelector('a[href]'))?.href }));
        return { ...page(), count: list.length, items };
      }
      const tables = deep('table').filter(visible).map((t) => {
        const all = [...t.rows].map((r) => [...r.cells].map(text));
        const head = t.tHead || t.rows[0]?.querySelector('th') ? all.shift() || [] : [];
        const key = (i) => head[i] || `column ${i + 1}`;
        return { caption: clean(t.caption?.innerText) || undefined, count: all.length, items: all.slice(0, max).map((r) => Object.fromEntries(r.map((c, i) => [key(i), c]))) };
      }).filter((t) => t.count);
      if (!tables.length) throw missing('There is no table on this page: say which elements repeat with rows (a CSS selector) and fields');
      return { ...page(), tables: tables.slice(0, 10) };
    },
    /** How the page is laid out, for a check of an app: is anything there, does it fit, did pictures load. */
    layout() {
      const root = document.scrollingElement || document.documentElement;
      // Not innerWidth: a phone zooms out to fit content that is too wide, and that number grows with it.
      const width = document.documentElement.clientWidth || innerWidth;
      const wide = root.scrollWidth > width + 2 ? deep('body *').filter((el) => visible(el) && el.getBoundingClientRect().right > width + 2).slice(0, 4).map((el) => `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${typeof el.className === 'string' && el.className.trim() ? `.${el.className.trim().split(/\s+/)[0]}` : ''}`) : [];
      return { ...page(), width, contentWidth: root.scrollWidth, height: root.scrollHeight, characters: clean(document.body?.innerText).length, drawn: deep('canvas,svg,img,video').filter(visible).length, broken: [...document.images].filter((i) => i.complete && !i.naturalWidth && i.src).slice(0, 10).map((i) => i.src.slice(0, 200)), wide };
    },
    /** While the person shows a task: what they click, type and choose, never what is in private fields. */
    record({ on }) {
      if (!on) return void stopRecording(), { ok: true };
      if (recording) return { ok: true };
      const say = (step) => { try { chrome.runtime.sendMessage({ type: 'record:step', step: { ...step, ...page() } }); } catch {} };
      const what = (el) => ({ name: name(el).slice(0, 120), role: role(el) });
      const click = (e) => {
        if (!e.isTrusted) return;
        const el = pressed(e.composedPath()[0]);
        // Typing and choosing are recorded when they are done.
        if (!el.matches?.(INTERACTIVE) || ['textbox', 'select', 'checkbox', 'radio', 'file'].includes(role(el))) return;
        say({ do: 'click', ...what(el) });
      };
      const change = (e) => {
        const el = e.composedPath()[0];
        if (!e.isTrusted || !el?.tagName) return;
        const s = secret(el);
        if (['checkbox', 'radio'].includes(el.type)) return say({ do: 'set', ...what(el), value: el.checked ? 'on' : 'off' });
        if (el.type === 'file') return say({ do: 'attach', ...what(el), value: [...el.files].map((f) => f.name).join(', ') });
        say({ do: el.tagName === 'SELECT' ? 'choose' : 'type', ...what(el), ...(s ? { private: true } : { value: clean(el.tagName === 'SELECT' ? el.selectedOptions[0]?.text : el.value).slice(0, 500) }) });
      };
      // Rich editors have no change event: what they hold is read when the person leaves them.
      const leave = (e) => { const el = e.composedPath()[0]; if (e.isTrusted && el?.isContentEditable && clean(el.innerText)) say({ do: 'type', ...what(el), value: clean(el.innerText).slice(0, 500) }); };
      const key = (e) => { if (e.isTrusted && e.key === 'Enter' && e.composedPath()[0]?.tagName === 'INPUT') { change(e); say({ do: 'press', name: 'Enter', role: 'key' }); } };
      const all = [['click', click], ['change', change], ['focusout', leave], ['keydown', key]];
      for (const [t, f] of all) document.addEventListener(t, f, true);
      recording = () => all.forEach(([t, f]) => document.removeEventListener(t, f, true));
      return { ok: true };
    },
    press(a) {
      const el = a.ref || a.selector || a.target ? resolve(a) : document.activeElement || document.body;
      const key = String(a.key || 'Enter');
      el.focus?.({ preventScroll: true });
      const ev = (t) => new KeyboardEvent(t, { key, code: key.length === 1 ? `Key${key.toUpperCase()}` : key, keyCode: { Enter: 13, Escape: 27, Tab: 9, ArrowDown: 40, ArrowUp: 38, ArrowLeft: 37, ArrowRight: 39, Backspace: 8 }[key] || key.charCodeAt(0), bubbles: true, cancelable: true, composed: true });
      const go = el.dispatchEvent(ev('keydown'));
      el.dispatchEvent(ev('keyup'));
      // A script's key event does not submit a form by itself, a person's Enter does.
      if (go && key === 'Enter' && el.tagName === 'INPUT' && el.form) el.form.requestSubmit();
      return { ok: true, key, ...page() };
    },
    scroll(a) {
      const box = a.ref || a.selector || a.target ? resolve(a) : document.scrollingElement;
      if (a.to === 'top') box.scrollTop = 0;
      else if (a.to === 'bottom') box.scrollTop = box.scrollHeight;
      else if (a.to === 'element' || (!a.by && box !== document.scrollingElement)) box.scrollIntoView({ block: 'center' });
      else box.scrollTop += Number(a.by) || innerHeight * 0.85;
      return { top: Math.round(box.scrollTop), height: box.scrollHeight, atEnd: box.scrollTop + box.clientHeight >= box.scrollHeight - 4 };
    },
    async wait_for(a) {
      const end = Date.now() + Math.min(20000, Math.max(500, (Number(a.seconds) || 10) * 1000));
      const there = () => (a.selector ? deep(a.selector).some(visible) : a.text ? document.body.innerText.toLowerCase().includes(String(a.text).toLowerCase()) : document.readyState === 'complete');
      while (!there()) {
        if (Date.now() > end) return { found: false, ...page() };
        await new Promise((r) => setTimeout(r, 200));
      }
      return { found: true, ...page() };
    },
    read_page(a) {
      const el = a.selector ? resolve(a) : document.body;
      return { ...page(), text: el.innerText?.slice(0, 50000), html: a.html ? el.innerHTML?.slice(0, 50000) : undefined };
    },
    get_page_text: () => ({ ...page(), text: document.body.innerText?.slice(0, 80000) }),
    find({ text }) {
      const q = clean(text).toLowerCase();
      if (!q) throw new Error('find needs text');
      const hits = [];
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      while (walker.nextNode() && hits.length < 20) {
        const n = walker.currentNode;
        if (!n.textContent.toLowerCase().includes(q) || !visible(n.parentElement)) continue;
        const el = pressed(n.parentElement);
        hits.push({ ref: refOf(el), role: role(el), text: clean(n.textContent).slice(0, 200) });
      }
      return { ...page(), count: hits.length, hits };
    },
  };
  return async (cmd, args) => {
    try {
      return await api[cmd](args || {});
    } catch (e) {
      return { error: e.message, ...(e.missing ? { missing: true } : {}) };
    }
  };
})();
