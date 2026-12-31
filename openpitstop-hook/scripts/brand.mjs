// Reads a website and writes everything the film needs: src/brand.json, plus the logo, fonts and screenshots in public/brand.
// Usage: node scripts/brand.mjs https://example.com
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { ensureBrowser } from '@remotion/renderer';
import { chromium } from 'playwright-core';

const link = process.argv[2];
if (!link) throw new Error('Give a website link: node scripts/brand.mjs https://example.com');
const site = new URL(link.includes('://') ? link : `https://${link}`);
if (site.protocol !== 'https:' && site.protocol !== 'http:') throw new Error(`Not a website link: ${link}`);
const DIR = 'public/brand';
const PAGES = 4; // desktop screenshots, one screen apart
const DESK = { width: 1200, height: 780 }; // the shape of the tiles in the film
const PHONE = { width: 402, height: 900 };

rmSync(DIR, { recursive: true, force: true });
mkdirSync(DIR, { recursive: true });
const status = await ensureBrowser();
if (!status.path) throw new Error(`Remotion has no browser to use: ${status.type}`);
const browser = await chromium.launch({ executablePath: status.path });
const styles = new Map(); // stylesheet url: text

async function visit(viewport, scale, isMobile) {
  const context = await browser.newContext({ viewport, deviceScaleFactor: scale, isMobile, colorScheme: 'light', reducedMotion: 'reduce' });
  const page = await context.newPage();
  page.on('response', async (r) => {
    if (r.request().resourceType() === 'stylesheet' && r.ok()) styles.set(r.url(), await r.text().catch(() => ''));
  });
  const answer = await page.goto(site.href, { waitUntil: 'load', timeout: 45_000 });
  if (!answer?.ok()) throw new Error(`${site.href} answered ${answer?.status()}`);
  await page.waitForTimeout(2500);
  await page.keyboard.press('Escape'); // closes most welcome dialogs
  await page.evaluate(() => document.querySelectorAll('[id*=cookie i], [class*=cookie i], [id*=consent i], [class*=consent i]').forEach((e) => { if (!['HTML', 'BODY', 'MAIN'].includes(e.tagName)) e.remove(); }));
  await page.waitForTimeout(400);
  return page;
}

/** The logo's place on the page, the brand colour, the type and the words, read inside the page. */
function read() {
  const clean = (s) => (s ?? '').split(/\s+/).join(' ').trim();
  const canvas = Object.assign(document.createElement('canvas'), { width: 1, height: 1 });
  const pen = canvas.getContext('2d', { willReadFrequently: true });
  const rgba = (css) => { // the canvas understands every colour format the page can use
    pen.clearRect(0, 0, 1, 1); pen.fillStyle = '#0000'; pen.fillStyle = css; pen.fillRect(0, 0, 1, 1);
    return [...pen.getImageData(0, 0, 1, 1).data];
  };
  const box = (e) => e.getBoundingClientRect();
  const seen = (e) => { const r = box(e), s = getComputedStyle(e); return r.width > 4 && r.height > 4 && s.visibility !== 'hidden' && s.opacity !== '0'; };

  // Logo: the first picture in the home link at the top, else the first picture in the header.
  const top = [...document.querySelectorAll('a[href]')].filter((a) => new URL(a.href).origin === location.origin && new URL(a.href).pathname.split('/').filter(Boolean).length <= 1 && box(a).top < 140 && seen(a));
  // Seasonal strips (snow, lights) can sit on the logo, so a mark-shaped picture wins over a wide one.
  const picture = (e) => { const all = [...e.querySelectorAll('svg, img')].filter(seen); return all.find((p) => box(p).width / box(p).height <= 1.7) ?? all[0]; };
  const holder = top.find(picture) ?? [...document.querySelectorAll('header, nav')].find((e) => seen(e) && picture(e));
  const mark = holder && picture(holder);
  let logo = null;
  if (mark) {
    const r = box(mark);
    logo = { word: clean(holder.innerText), x: r.x + r.width / 2, y: r.y + r.height / 2, width: r.width, height: r.height };
    if (mark.tagName === 'IMG') logo.src = mark.currentSrc || mark.src;
    else {
      const copy = mark.cloneNode(true);
      const [from, to] = [[mark, ...mark.querySelectorAll('*')], [copy, ...copy.querySelectorAll('*')]];
      from.forEach((e, i) => { const s = getComputedStyle(e); for (const k of ['fill', 'stroke', 'stroke-width', 'opacity', 'color']) to[i].style.setProperty(k, s.getPropertyValue(k)); });
      from.forEach((e, i) => { if (e.tagName.toLowerCase() === 'use') { const t = document.querySelector(e.getAttribute('href') ?? e.getAttribute('xlink:href')); if (t) to[i].replaceWith(...t.cloneNode(true).childNodes); } });
      copy.removeAttribute('class'); copy.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
      if (!copy.getAttribute('viewBox')) copy.setAttribute('viewBox', `0 0 ${r.width} ${r.height}`);
      logo.svg = copy.outerHTML;
    }
  }
  const icons = [...document.querySelectorAll('link[rel~=icon], link[rel=apple-touch-icon]')].map((l) => ({ src: l.href, size: l.rel === 'apple-touch-icon' ? 180 : l.type === 'image/svg+xml' ? 170 : parseInt(l.sizes?.value) || 32 })).sort((a, b) => b.size - a.size);

  // Brand colour: the strongest colour on buttons, links and badges, by how much of the page it covers.
  const votes = new Map();
  const vote = (css, weight) => {
    const [r, g, b, a] = rgba(css);
    const spread = Math.max(r, g, b) - Math.min(r, g, b);
    if (a < 200 || spread < 60) return;
    const key = [r, g, b].map((v) => v >> 4).join();
    const v = votes.get(key) ?? { n: 0, rgb: [r, g, b] };
    v.n += weight * (spread / 255); votes.set(key, v);
  };
  const first = (image) => { const at = Math.min(...['rgb', 'oklch', 'oklab', 'lab(', 'lch(', 'color('].map((k) => image.indexOf(k)).filter((i) => i >= 0)); return Number.isFinite(at) ? image.slice(at, image.indexOf(')', at) + 1) : null; };
  for (const e of document.querySelectorAll('a, button, [role=button]')) {
    if (!seen(e)) continue;
    const s = getComputedStyle(e), r = box(e);
    const area = Math.min(20_000, r.width * r.height);
    vote(s.backgroundColor, area * 3);
    const g = s.backgroundImage.includes('gradient') && first(s.backgroundImage);
    if (g) vote(g, area * 3);
    vote(s.color, area * 0.15);
  }
  for (const e of document.querySelectorAll('h1, h1 *, h2 *')) if (seen(e)) vote(getComputedStyle(e).color, 4000);
  const root = getComputedStyle(document.documentElement);
  for (const k of ['--primary', '--accent', '--brand', '--color-primary', '--color-accent', '--color-brand']) { const v = root.getPropertyValue(k).trim(); if (v && CSS.supports('color', v)) vote(v, 12_000); }
  const accents = [...votes.values()].sort((a, b) => b.n - a.n).slice(0, 5).map((v) => '#' + v.rgb.map((c) => c.toString(16).padStart(2, '0')).join(''));

  // The headline is the biggest type on the first screen, which is not always the h1.
  const h1 = [...document.querySelectorAll('h1, h2, p, div, span')].filter((e) => { const n = clean(e.innerText).length; return n > 7 && n < 90 && box(e).top < innerHeight && seen(e); }).sort((a, b) => parseFloat(getComputedStyle(b).fontSize) - parseFloat(getComputedStyle(a).fontSize) || (b.tagName === 'H1') - (a.tagName === 'H1') || clean(b.innerText).length - clean(a.innerText).length)[0] ?? document.querySelector('h1');
  const family = (e) => (e ? getComputedStyle(e).fontFamily.split(',')[0].trim().split('"').join('').split("'").join('') : 'sans-serif');
  const words = (q, max) => [...new Set([...document.querySelectorAll(q)].filter(seen).map((e) => clean(e.textContent)).filter((t) => t && t.length <= max))];
  const meta = (n) => clean(document.querySelector(`meta[name="${n}"], meta[property="${n}"]`)?.content);
  return {
    logo, icons, accents,
    dark: (() => { const [r, g, b, a] = rgba(getComputedStyle(document.body).backgroundColor); const [r2, g2, b2, a2] = rgba(root.backgroundColor); return (a > 128 ? r + g + b : a2 > 128 ? r2 + g2 + b2 : 765) < 240; })(),
    fonts: { display: family(h1), body: family(document.querySelector('p') ?? document.body), weight: h1 ? Number(getComputedStyle(h1).fontWeight) : 600 },
    inline: [...document.querySelectorAll('style')].map((s) => s.textContent).join('\n'),
    text: { siteName: meta('og:site_name') || meta('application-name'), title: clean(document.title), description: meta('description'), h1: clean(h1?.innerText), h2: words('h2', 80), h3: words('h3', 60), nav: words('header a, nav a', 24), buttons: words('main button, main a[class]', 32), code: words('code, pre', 200) },
  };
}

const [desk, phone] = await Promise.all([visit(DESK, 2, false), visit(PHONE, 3, true)]);
const [found, onPhone] = await Promise.all([desk.evaluate(read), phone.evaluate(read)]);
await phone.screenshot({ path: `${DIR}/phone.png` });
const shots = [];
const tall = await desk.evaluate(() => document.documentElement.scrollHeight);
for (let i = 0; i < PAGES; i++) {
  const y = i * DESK.height;
  if (i && y > tall - DESK.height / 2) break;
  await desk.evaluate((to) => window.scrollTo({ top: to, behavior: 'instant' }), y);
  await desk.waitForTimeout(900);
  await desk.keyboard.press('Escape'); // a dialog can open on scroll
  await desk.waitForTimeout(300);
  await desk.screenshot({ path: `${DIR}/page-${i}.png` });
  shots.push(`page-${i}.png`);
}

/** Draws the logo large on nothing, trims it, and works out how it has to be coloured on dark and on the brand colour. */
async function drawLogo() {
  const blank = await (await browser.newContext({ viewport: { width: 1100, height: 1100 } })).newPage();
  const inline = async (src) => { // through the site's own page, so relative rules and cookies hold
    if (src.startsWith('data:')) return src;
    const r = await desk.request.get(src);
    if (!r.ok()) throw new Error(`${src} answered ${r.status()}`);
    return `data:${(r.headers()['content-type'] ?? 'image/png').split(';')[0]};base64,${(await r.body()).toString('base64')}`;
  };
  const wide = found.logo && found.logo.width / found.logo.height > 1.7; // a word, not a mark
  const tries = [];
  if (found.logo && !wide) tries.push(['navbar', async () => found.logo.svg ? `data:image/svg+xml;base64,${Buffer.from(found.logo.svg).toString('base64')}` : inline(found.logo.src)]);
  for (const i of found.icons) tries.push(['site icon', () => inline(i.src)]);
  if (wide) tries.push(['navbar word', async () => found.logo.svg ? `data:image/svg+xml;base64,${Buffer.from(found.logo.svg).toString('base64')}` : inline(found.logo.src)]);
  tries.push(['favicon.ico', () => inline(new URL('/favicon.ico', site).href)]);
  const skippedLogos = [];
  for (const [from, get] of tries) {
    try {
      const drawn = await blank.evaluate(async (src) => {
        const img = new Image();
        await new Promise((ok, no) => { img.onload = ok; img.onerror = () => no(new Error('not a picture')); img.src = src; });
        const ratio = (img.naturalWidth || 1) / (img.naturalHeight || 1);
        const c = Object.assign(document.createElement('canvas'), ratio > 1 ? { width: 1024, height: Math.round(1024 / ratio) } : { width: Math.round(1024 * ratio), height: 1024 });
        const g = c.getContext('2d', { willReadFrequently: true });
        g.drawImage(img, 0, 0, c.width, c.height);
        const { data } = g.getImageData(0, 0, c.width, c.height);
        let [x0, y0, x1, y1, ink, light] = [c.width, c.height, 0, 0, 0, 0];
        const tones = new Map();
        for (let y = 0; y < c.height; y++) for (let x = 0; x < c.width; x++) {
          const i = (y * c.width + x) * 4;
          if (data[i + 3] < 128) continue;
          x0 = Math.min(x0, x); x1 = Math.max(x1, x); y0 = Math.min(y0, y); y1 = Math.max(y1, y);
          const [r, gr, b] = [data[i], data[i + 1], data[i + 2]];
          ink++; light += (r * 0.3 + gr * 0.59 + b * 0.11) / 255;
          const lum = Math.floor((r * 0.3 + gr * 0.59 + b * 0.11) / 52);
          tones.set(lum, (tones.get(lum) ?? 0) + 1);
        }
        if (!ink) throw new Error('empty picture');
        const [w, h] = [x1 - x0 + 1, y1 - y0 + 1];
        const out = Object.assign(document.createElement('canvas'), { width: w, height: h });
        out.getContext('2d').drawImage(c, x0, y0, w, h, 0, 0, w, h);
        // The same picture as text, for the big ASCII shot.
        const cols = 84, rows = Math.max(1, Math.round((cols * 0.6 * h) / w));
        const small = Object.assign(document.createElement('canvas'), { width: cols, height: rows });
        const sg = small.getContext('2d', { willReadFrequently: true });
        sg.drawImage(out, 0, 0, cols, rows);
        const sd = sg.getImageData(0, 0, cols, rows).data;
        const main = [...tones].filter(([, n]) => n / ink > 0.06).map(([t]) => t);
        const spread = Math.max(...main) - Math.min(...main); // 0: one tone, 4: black next to white
        const ramp = spread > 2 ? '@#%*+=-:.' : null;
        const ascii = Array.from({ length: rows }, (_, y) => Array.from({ length: cols }, (_, x) => { const i = (y * cols + x) * 4; return sd[i + 3] < 90 ? ' ' : ramp ? ramp[Math.min(8, Math.floor(((sd[i] * 0.3 + sd[i + 1] * 0.59 + sd[i + 2] * 0.11) / 256) * 9))] : '#'; }).join(''));
        return { url: out.toDataURL(), w, h, filled: ink / (w * h), light: light / ink, spread, ascii };
      }, await get());
      writeFileSync(`${DIR}/logo.png`, Buffer.from(drawn.url.split(',')[1], 'base64'));
      // badge: a filled square that brings its own background. flat: one shape that can turn white. detailed: keeps its colours, with a white edge on dark.
      const kind = drawn.filled > 0.93 && Math.abs(drawn.w / drawn.h - 1) < 0.1 ? 'badge' : drawn.spread <= 2 ? 'flat' : 'detailed';
      return { from, kind, light: drawn.light > 0.85, ratio: drawn.w / drawn.h, ascii: drawn.ascii };
    } catch (e) {
      skippedLogos.push(`${from}: ${e.message.split('\n')[0]}`);
      console.warn(`Skipped the ${from}: ${e.message.split('\n')[0]}`);
    }
  }
  throw new Error(`Found no logo on ${site.href}. Tried ${skippedLogos.join('; ') || 'none'}. Save one as ${DIR}/logo.png and fill in "logo" in src/brand.json by hand.`);
}
const { ascii, ...logo } = await drawLogo();

/** Downloads the families the headline and the text use. Without a file the film falls back to the system's font of that name. */
async function saveFonts() {
  const faces = [];
  const wanted = new Set([found.fonts.display, found.fonts.body]);
  for (const [base, css] of [...styles, [site.href, found.inline]]) {
    for (const part of css.split('@font-face').slice(1)) {
      const rules = Object.fromEntries(part.slice(part.indexOf('{') + 1, part.indexOf('}')).split(';').map((r) => [r.slice(0, r.indexOf(':')).trim().toLowerCase(), r.slice(r.indexOf(':') + 1).trim()]));
      const family = (rules['font-family'] ?? '').split('"').join('').split("'").join('');
      const range = (rules['unicode-range'] ?? '').toUpperCase();
      if (!wanted.has(family) || (range && !['U+0000', 'U+00??', 'U+00-', 'U+0-', 'U+20-', 'U+0020', 'U+??'].some((k) => range.includes(k))) || (rules['font-style'] ?? 'normal').includes('italic')) continue;
      const source = (rules.src ?? '').split('url(').slice(1).map((s) => s.slice(0, s.indexOf(')')).split('"').join('').split("'").join('')).find((s) => s.includes('woff')) ;
      if (!source || source.startsWith('data:') || faces.some((f) => f.family === family && f.weight === (rules['font-weight'] ?? '400'))) continue;
      const url = new URL(source, base).href;
      const r = await desk.request.get(url).catch(() => null);
      if (!r?.ok()) { console.warn(`Skipped the font ${url}`); continue; }
      const file = `font-${faces.length}.${url.includes('.woff2') ? 'woff2' : 'woff'}`;
      writeFileSync(`${DIR}/${file}`, await r.body());
      faces.push({ family, file, weight: rules['font-weight'] ?? '400' });
    }
  }
  for (const f of wanted) if (!faces.some((k) => k.family === f)) console.warn(`No font file for "${f}", using the system's`);
  return faces;
}
const faces = await saveFonts();
await browser.close();

const domain = site.hostname.startsWith('www.') ? site.hostname.slice(4) : site.hostname;
const t = found.text;
const separators = [' | ', ' - ', ' – ', ' — ', ': ', ' · '];
const guess = domain.split('.').at(-2) ?? domain;
const parts = separators.reduce((list, s) => list.flatMap((p) => p.split(s)), [found.logo?.word ?? '', t.siteName, t.title]).map((p) => p.trim()).filter(Boolean);
const plain = (s) => s.toLowerCase().split(' ').join('').split('.').join('');
const name = parts.find((p) => [plain(guess), plain(domain)].includes(plain(p))) ?? parts.find((p) => p.length <= 16 && plain(guess).includes(plain(p))) ?? (guess[0].toUpperCase() + guess.slice(1));
const short = (list, max) => [...new Map(list.map((w) => [plain(w), w[0].toUpperCase() + w.slice(1)])).values()].filter((w) => w.length <= max && ![plain(name), plain(domain)].includes(plain(w)));
const pool = short([...t.nav, ...t.h3, ...t.h2, ...t.buttons], 18);
const word = (i) => pool[i % Math.max(1, pool.length)] ?? name;
const headline = t.h1.length && t.h1.length <= 60 ? t.h1 : t.h2.find((h) => h.length <= 60) ?? t.description.slice(0, 60);
const icons = ['Sparkles', 'Zap', 'Heart', 'Bell', 'Star', 'Send', 'Layers', 'Clock', 'Shield'];
const brand = {
  name, domain, accent: found.accents[0] ?? '#111111', dark: found.dark,
  logo, phoneLogo: onPhone.logo ? { x: onPhone.logo.x, y: onPhone.logo.y } : null,
  fonts: { ...found.fonts, faces },
  headline, shout: `Meet ${name}.`, footer: domain,
  intro: [word(0), word(1), word(2)], prompt: t.buttons[0] ?? `Try ${name}`, chips: [word(3), word(4), word(5)], keys: [...name.toLowerCase()].slice(0, 2),
  words: [word(0), word(1), word(2), word(3)], topics: Array.from({ length: 8 }, (_, i) => word(i)), ends: name,
  command: t.code.find((c) => c.length <= 90) ?? `$ open ${domain}`,
  rows: Array.from({ length: 4 }, (_, i) => ({ title: word(i), text: domain, icon: icons[i] })),
  icons, shots, screen: shots[1] ?? shots[0], closeup: shots[1] ?? shots[0], sound: null,
};
writeFileSync('src/brand.json', `${JSON.stringify(brand, null, 2)}\n`);
writeFileSync(`${DIR}/ascii.json`, JSON.stringify(ascii));
writeFileSync(`${DIR}/site.json`, `${JSON.stringify({ ...t, accents: found.accents }, null, 2)}\n`);
console.log(`${name}: accent ${brand.accent}, ${logo.kind} logo from the ${logo.from}, ${faces.length} font files, ${shots.length} screenshots.`);
console.log(`The site's own words are in ${DIR}/site.json. Now rewrite the text in src/brand.json with them.`);
