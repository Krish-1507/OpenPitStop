import { icons as lucide } from 'lucide-react';
import { type CSSProperties, type ReactNode, useEffect, useState } from 'react';
import { AbsoluteFill, Audio, continueRender, delayRender, Img, random, useCurrentFrame } from 'remotion';
import { brand, color, file, fit, fontsReady, mono, onAccentIsWhite, stack, widthOf } from './brand';
import { hills } from './hills';
import { progress, travel } from './motion';
import { CARDS_DARK, cuts, type SceneId, total } from './timeline';

// The logo never leaves the middle of the frame while everything else cuts around it, in the brand colour, black and white only.
const [CX, CY] = [960, 540];
const { ratio } = brand.logo;
const MARK_H = ratio >= 1 ? 160 / Math.min(ratio, 2) : 184;
const HALF = (MARK_H * ratio) / 2;
const LEFT = CX - HALF; // words and lists line up with the logo's left edge
const DAWN = `linear-gradient(${color.darkest}, ${color.dark} 30%, ${color.accent} 54%, ${color.bright} 70%, ${color.soft} 86%, ${color.pale})`;

type Ground = 'light' | 'dark' | 'accent';
/** The logo, coloured for what is behind it: a flat one turns black or white, a detailed one gets a white edge, a badge stays as it is. */
const Mark = ({ size = MARK_H, on = 'light', style }: { size?: number; on?: Ground; style?: CSSProperties }) => {
  const white = on === 'dark' || (on === 'accent' && onAccentIsWhite);
  const e = Math.max(2, size / 46);
  const edge = [[e, 0], [-e, 0], [0, e], [0, -e]].map(([x, y]) => `drop-shadow(${x}px ${y}px 0 #fff)`).join(' ');
  const flat = white ? 'brightness(0) invert(1)' : on === 'accent' || brand.logo.light ? 'brightness(0)' : undefined;
  const filter = brand.logo.kind === 'flat' ? flat : brand.logo.kind === 'detailed' && on !== 'light' ? edge : undefined;
  return <Img src={file('logo.png')} style={{ height: size, width: size * ratio, maxWidth: 'none', display: 'block', borderRadius: brand.logo.kind === 'badge' ? size * 0.23 : undefined, filter, ...style }} />;
};
const At = ({ x = CX, y = CY, children, style }: { x?: number; y?: number; children?: ReactNode; style?: CSSProperties }) => (
  <div style={{ position: 'absolute', left: x, top: y, transform: 'translate(-50%, -50%)', ...style }}>{children}</div>
);
const Fill = ({ bg, children }: { bg: string; children?: ReactNode }) => <AbsoluteFill style={{ background: bg, overflow: 'hidden' }}>{children}</AbsoluteFill>;
const type = (size: number, ink = '#fff'): CSSProperties => ({ fontFamily: stack(brand.fonts.display), fontWeight: brand.fonts.weight, fontSize: size, lineHeight: 1, letterSpacing: '-0.03em', whiteSpace: 'nowrap', color: ink });
const text = (size: number, ink: string, weight = 500): CSSProperties => ({ fontFamily: stack(brand.fonts.body), fontWeight: weight, fontSize: size, lineHeight: 1, letterSpacing: '-0.015em', whiteSpace: 'nowrap', color: ink });
const middle: CSSProperties = { position: 'absolute', transform: 'translateY(-50%)' };
/** The logo with a word beside it. */
const Lockup = ({ bg, children, ink = '#fff' }: { bg: string; children: string; ink?: string }) => (
  <Fill bg={bg}><div style={{ ...type(fit(children, 96, 1900 - CX - HALF - 60), ink), ...middle, left: CX + HALF + 30, top: CY }}>{children}</div></Fill>
);

/** One of the brand's icons on a tile: a lucide icon by name, or a picture file as it is. */
const Tile = ({ icon, size, bg = color.accent, ink = color.on, style }: { icon: string; size: number; bg?: string; ink?: string; style?: CSSProperties }) => {
  if (icon.includes('.')) return <Img src={file(icon)} style={{ width: size, height: size, objectFit: 'contain', display: 'block', filter: 'drop-shadow(0 8px 14px #0003)', ...style, background: undefined, boxShadow: undefined }} />;
  const Icon = lucide[icon as keyof typeof lucide];
  if (!Icon) throw new Error(`brand.json: no lucide icon is called "${icon}" (see lucide.dev/icons)`);
  return <div style={{ width: size, height: size, borderRadius: size * 0.23, background: bg, display: 'grid', placeItems: 'center', boxShadow: `inset 0 ${size / 90}px 0 #ffffff40`, ...style }}><Icon size={size * 0.56} color={ink} strokeWidth={2.1} /></div>;
};
const TILE_LOGO = 242;
const LogoTile = () => brand.logo.kind === 'badge'
  ? <Mark size={TILE_LOGO} />
  : <div style={{ width: TILE_LOGO, height: TILE_LOGO, borderRadius: 56, background: `linear-gradient(#fff, ${color.pale})`, display: 'grid', placeItems: 'center', boxShadow: '0 0 0 2px #0000000f, 0 14px 34px #0003' }}><Mark size={Math.min(TILE_LOGO * 0.74, (TILE_LOGO * 0.74) / ratio)} /></div>;

type P = { f: number; g: number; len: number }; // f: frames into the scene, g: frames into the film

const Build = () => (
  <Fill bg={color.canvas}>
    {[-124, 124].map((d) => <div key={d} style={{ position: 'absolute', left: CX + d, top: 170, width: 2, height: 740, background: color.line }} />)}
    {[-124, 124].map((d) => <div key={d} style={{ position: 'absolute', top: CY + d, left: 320, width: 1280, height: 2, background: color.line }} />)}
    <At><LogoTile /></At>
    <div style={{ ...type(fit(brand.name, 66, 440), color.ink), ...middle, right: 1920 - CX + 180, top: CY }}>{brand.name}</div>
    <div style={{ ...middle, left: CX + 184, top: CY, display: 'grid', gap: 13 }}>{brand.intro.map((w, i) => <span key={w} style={text(31, i ? color.faint : color.ink, i ? 500 : 600)}>{w}</span>)}</div>
  </Fill>
);
const Field = () => (
  <Fill bg={color.canvas}>
    <div style={{ position: 'absolute', left: LEFT - 74, top: CY - 118, width: 1000, height: 236, borderRadius: 118, background: '#fff', boxShadow: '0 0 0 2px #0000000f, 0 14px 40px #0000000d' }} />
    <div style={{ ...text(fit(brand.prompt, 54, 620 - HALF * 2 + 20, brand.fonts.body, 500), color.muted), ...middle, left: CX + HALF + 40, top: CY }}>{brand.prompt}</div>
    <div style={{ position: 'absolute', left: LEFT + 718, top: CY - 90, width: 180, height: 180, borderRadius: 90, background: color.accent, display: 'grid', placeItems: 'center' }}><lucide.ArrowUp size={86} color={color.on} strokeWidth={2.2} /></div>
  </Fill>
);
const Chip = ({ children, on }: { children: string; on?: boolean }) => <div style={{ ...text(42, on ? color.on : color.ink, 600), height: 112, padding: '0 40px', borderRadius: 28, background: on ? color.accent : '#eaeaec', lineHeight: '112px' }}>{children}</div>;
const Chips = () => (
  <Fill bg={color.canvas}>
    <div style={{ ...middle, right: 1920 - LEFT + 50, top: CY, display: 'flex', gap: 24 }}><Chip>{brand.chips[0]}</Chip><Chip on>{brand.chips[1]}</Chip></div>
    <div style={{ ...middle, left: CX + HALF + 26, top: CY, display: 'flex', alignItems: 'center', gap: 36 }}><span style={type(fit(brand.name, 84, 460), color.ink)}>{brand.name}</span><Chip>{brand.chips[2]}</Chip></div>
  </Fill>
);
const Keys = () => {
  const own = Math.max(196, HALF * 2 + 30);
  return (
    <Fill bg={DAWN}>
      <div style={{ ...middle, right: 1920 - CX - own / 2 - 20, top: CY, height: 248, padding: 20, boxSizing: 'border-box', borderRadius: 50, display: 'flex', gap: 16, background: '#141416', boxShadow: '0 0 0 2px #ffffff1f, 0 24px 60px #0000006b' }}>
        {brand.keys.map((k, i) => <div key={i} style={{ ...type(86), width: 190, borderRadius: 34, background: 'linear-gradient(#38383c, #2a2a2d)', boxShadow: 'inset 0 2px 0 #ffffff24, 0 6px 0 #0a0a0b', display: 'grid', placeItems: 'center' }}>{k}</div>)}
        <div style={{ width: own, borderRadius: 34, background: color.accent, boxShadow: `inset 0 2px 0 #ffffff4d, 0 6px 0 ${color.dark}` }} />
      </div>
    </Fill>
  );
};
/** A soundwave of small squares, larger where the light falls. */
const Wave = ({ g, bright }: P & { bright?: boolean }) => {
  const step = 12;
  const d = ['', '', '', ''];
  for (let x = 0; x < 1920; x += step) {
    const u = (x - CX) / 960;
    const y0 = 290 + 560 * u * u * (1.1 - 0.35 * u * u) + 30 * Math.sin(x / 34 + g / 6) * Math.cos(x / 131);
    for (let y = 0; y < 1080; y += step) {
      const v = Math.exp(-(((y - y0) / (y < y0 ? 80 : 150)) ** 2)) * (0.8 + 0.2 * Math.sin(x / 9));
      const q = Math.min(3, Math.floor(v * 4.4));
      const s = 3 + q * 2.4;
      d[q] += `M${x} ${y}h${s}v${s}h-${s}z`;
    }
  }
  const tones = bright ? [color.dark + '66', color.bright, color.soft, color.pale] : [color.deep, color.dark, color.accent, color.bright];
  return <Fill bg={bright ? color.accent : color.darkest}><svg width="1920" height="1080">{d.map((p, i) => <path key={i} d={p} fill={tones[i]} />)}</svg></Fill>;
};
const Marquee = ({ g }: P) => (
  <Fill bg={color.accent}>
    {[-1, 1].map((side) => <div key={side} style={{ ...type(330, color.deep), position: 'absolute', whiteSpace: 'pre', top: side < 0 ? -170 : 890, left: side < 0 ? -520 - g * 4 : -1400 + g * 4 }}>{`${brand.domain}  `.repeat(5)}</div>)}
  </Fill>
);
const Lines = ({ g }: P) => (
  <Fill bg={color.night}>
    <svg width="1920" height="1080" fill="none" stroke="#fff" strokeWidth="2" opacity="0.24">
      {Array.from({ length: 46 }, (_, i) => <path key={i} d={Array.from({ length: 81 }, (_, k) => `${k ? 'L' : 'M'}${k * 24} ${(i * 25 - 20 + 27 * Math.sin((k * 24) / 108 + i / 7 - g / 10)).toFixed(1)}`).join('')} />)}
    </svg>
  </Fill>
);
const Hills = ({ zoom = 1, blur = 0 }: { zoom?: number; blur?: number }) => <Img src={hills()} style={{ position: 'absolute', inset: 0, width: '100%', height: '100%', imageRendering: blur ? undefined : 'pixelated', transform: `scale(${zoom})`, filter: blur ? `blur(${blur}px)` : undefined }} />;
const Words = () => (
  <Fill bg={color.accent}>
    {brand.topics.map((w, i) => {
      const row = i < 4 ? i - 4 : i - 3; // four above the logo, four below
      return <div key={i} style={{ ...type(fit(w, 78, 1880 - LEFT), color.on), ...middle, left: LEFT, top: CY + row * 114 + Math.sign(row) * Math.max(0, MARK_H / 2 - 62), opacity: [1, 1, 0.6, 0.35][Math.abs(row) - 1] }}>{w}</div>;
    })}
  </Fill>
);
const Orbit = ({ f }: P) => (
  <Fill bg={color.night}>
    {brand.icons.map((icon, i) => {
      const a = (i / brand.icons.length) * Math.PI * 2 + f / 50 - 0.3;
      return <At key={i} x={CX + 565 * Math.cos(a)} y={CY + 385 * Math.sin(a)}><Tile icon={icon} size={icon.includes('.') ? 210 : 168} style={{ transform: `rotate(${[-12, 8, -5, 11, -8, 6, -10, 7, 12][i]}deg)` }} /></At>;
    })}
  </Fill>
);
const Terminal = ({ f, len }: P) => {
  const rest = brand.command.length * 0.65; // already typed when the scene cuts in
  const size = Math.min(62, 1500 / (0.6 * Math.max(...brand.command.split('\n').map((l) => l.length))));
  return (
    <Fill bg={`radial-gradient(75% 80% at 50% 50%, ${color.deep}, ${color.darkest} 75%)`}>
      <div style={{ position: 'absolute', left: 120, top: 250, transform: 'rotate(-7deg)', transformOrigin: '0 0', whiteSpace: 'pre', fontFamily: mono, fontStyle: 'italic', fontWeight: 600, fontSize: size, lineHeight: 1.5, color: color.bright, textShadow: `0 0 18px ${color.accent}` }}>
        {brand.command.slice(0, Math.ceil(rest + (brand.command.length - rest) * (f / (len - 1))))}<span style={{ background: color.soft }}> </span>
      </div>
      <AbsoluteFill style={{ background: 'repeating-linear-gradient(#0000 0 4px, #0000003d 4px 7px)' }} />
    </Fill>
  );
};
const List = ({ f, len }: P) => {
  const own = { title: brand.name, text: brand.domain, icon: '' };
  const x = CX + Math.max(HALF, 68) + 50;
  return (
    <Fill bg="#1c1c1e">
      <div style={{ position: 'absolute', left: CX - Math.max(HALF, 68) - 42, top: CY - 116, width: 1080, height: 232, borderRadius: 38, background: '#ffffff12' }} />
      {[...brand.rows.slice(0, 2), own, ...brand.rows.slice(2)].map((row, i) => {
        const y = CY + (i - 2) * 222 + (i === 2 ? 0 : 8 - (8 * f) / len);
        return (
          <div key={i}>
            {row.icon && <At y={y}><Tile icon={row.icon} size={row.icon.includes('.') ? 176 : 136} /></At>}
            <div style={{ ...middle, left: x, top: y, display: 'grid', gap: 20 }}><span style={text(50, '#fff', 600)}>{row.title}</span><span style={text(fit(row.text, 36, 1880 - x, brand.fonts.body, 500), '#98989f')}>{row.text}</span></div>
          </div>
        );
      })}
    </Fill>
  );
};
const Dock = () => (
  <Fill bg={color.deep}>
    <Hills zoom={1.25} blur={26} />
    <div style={{ position: 'absolute', left: 66, right: 66, top: CY - 168, height: 372, borderRadius: 92, background: '#ffffff45', boxShadow: 'inset 0 0 0 3px #ffffff8c, 0 30px 80px #0006' }} />
    {[...brand.icons.slice(0, 3), '', ...brand.icons.slice(3, 6)].map((icon, i) => <At key={i} x={CX + (i - 3) * 246}>{icon ? <Tile icon={icon} size={icon.includes('.') ? 226 : 200} bg={i % 2 ? '#fff' : color.accent} ink={i % 2 ? color.dark : color.on} style={{ boxShadow: '0 12px 28px #0004' }} /> : <LogoTile />}</At>)}
    <div style={{ position: 'absolute', left: CX - 7, top: CY + 162, width: 14, height: 14, borderRadius: 7, background: color.darkest }} />
    <At y={CY - 268} style={{ ...type(fit(brand.name, 62, 900), color.ink), padding: '36px 56px', borderRadius: 40, background: '#fff' }}>{brand.name}</At>
    <div style={{ position: 'absolute', left: CX - 20, top: CY - 202, borderLeft: '20px solid #0000', borderRight: '20px solid #0000', borderTop: '22px solid #fff' }} />
  </Fill>
);
/** The live site on a phone. The page's own logo sits where the logo is pinned. */
const PT = 2.4; // frame pixels per point
const BAR = 58; // the status bar, in points
const Phone = ({ f }: P) => {
  const [w, bezel] = [402 * PT, 24];
  const logo = brand.phoneLogo ?? { x: 201, y: 40 };
  const ink = brand.dark ? '#fff' : color.ink;
  return (
    <Fill bg={color.accent}>
      <div style={{ position: 'absolute', left: CX - logo.x * PT - bezel, top: CY - (BAR + logo.y) * PT - bezel + 14 * (1 - progress(f, 0, 14)), width: w + bezel * 2, height: 2300, borderRadius: 178, background: '#0b0b0d', boxShadow: 'inset 0 0 0 5px #55555a, inset 0 0 0 9px #1c1c1f, 0 40px 90px #0007' }}>
        {[[-10, 330, 84], [-10, 480, 150], [-10, 660, 150], [w + bezel * 2, 520, 240]].map(([x, y, h]) => <div key={y} style={{ position: 'absolute', left: x, top: y, width: 10, height: h, background: '#3a3a3e', borderRadius: 4 }} />)}
        <div style={{ position: 'absolute', inset: bezel, borderRadius: 154, overflow: 'hidden', background: brand.dark ? color.night : '#fff' }}>
          <Img src={file('phone.png')} style={{ position: 'absolute', left: 0, top: BAR * PT, width: w, maxWidth: 'none' }} />
          <div style={{ ...text(17 * PT, ink, 600), position: 'absolute', left: 52 * PT, top: 22 * PT }}>9:41</div>
          <div style={{ position: 'absolute', left: w / 2 - 62 * PT, top: 12 * PT, width: 124 * PT, height: 36 * PT, borderRadius: 60, background: '#000' }} />
          <svg width={72 * PT} height={13 * PT} viewBox="0 0 72 13" style={{ position: 'absolute', right: 34 * PT, top: 23 * PT }} fill={ink}>
            {[0, 1, 2, 3].map((i) => <rect key={i} x={i * 4.8} y={9 - i * 3} width="3.2" height={4 + i * 3} rx="1" />)}
            <path d="M24.5 4.4a10.5 10.5 0 0 1 14.5 0l-1.5 1.6a8.3 8.3 0 0 0-11.5 0zM27.3 7.4a6.4 6.4 0 0 1 8.9 0l-4.4 4.8z" />
            <rect x="44.5" y=".5" width="23" height="12" rx="3.8" fill="none" stroke={ink} strokeOpacity=".4" /><rect x="46" y="2" width="20" height="9" rx="2.4" /><path d="M69 4.5v4c1-.3 1.6-1.1 1.6-2s-.6-1.7-1.6-2z" opacity=".45" />
          </svg>
        </div>
      </div>
    </Fill>
  );
};
/** The product so close that it fills the frame: its own first screen, tilted and lit in the brand colour. */
const Closeup = ({ f, len }: P) => (
  <Fill bg={color.accent}>
    <AbsoluteFill style={{ perspective: 1600 }}><Img src={file(brand.closeup)} style={{ position: 'absolute', left: -260, top: -240, width: 2440, maxWidth: 'none', transform: `rotateX(24deg) rotateZ(-9deg) scale(${1.12 + (0.05 * f) / len})`, filter: `grayscale(1) ${brand.dark ? 'invert(1) ' : ''}contrast(1.15)` }} /></AbsoluteFill>
    <AbsoluteFill style={{ background: color.accent, mixBlendMode: 'multiply' }} />
    <AbsoluteFill style={{ background: `radial-gradient(420px 340px at 50% 50%, ${color.accent} 30%, #0000), radial-gradient(95% 100% at 48% 42%, #0000 45%, ${color.darkest}d9)` }} />
  </Fill>
);
const lights = ['#ff5f57', '#febc2e', '#28c840'];
const Laptop = () => {
  const [w, h, x0, y0] = [1330, 850, CX - 665, 92];
  const inner = w - 300;
  return (
    <Fill bg={color.night}>
      <div style={{ position: 'absolute', left: x0 - 22, top: y0 - 22, width: w + 44, height: h + 36, borderRadius: '46px 46px 0 0', background: '#030304', boxShadow: 'inset 0 0 0 3px #6e6e74, 0 0 0 1px #000' }} />
      <div style={{ position: 'absolute', left: x0, top: y0, width: w, height: h, borderRadius: '26px 26px 0 0', overflow: 'hidden' }}>
        <Hills />
        <div style={{ ...text(19, '#fff'), position: 'absolute', inset: '0 0 auto', height: 38, padding: '0 26px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', background: '#ffffff29' }}><span style={{ display: 'flex', gap: 24 }}><b>{brand.name}</b><span>File</span><span>Edit</span><span>View</span></span><span>9:41</span></div>
        <div style={{ position: 'absolute', left: w / 2 - 90, top: 0, width: 180, height: 36, borderRadius: '0 0 16px 16px', background: '#030304' }} />
        <div style={{ position: 'absolute', left: 150, top: 72, width: inner, height: 740, borderRadius: 24, overflow: 'hidden', background: '#fff', boxShadow: '0 0 0 1px #0003, 0 34px 70px #0000008c' }}>
          <div style={{ height: 56, display: 'flex', alignItems: 'center', gap: 11, padding: '0 22px', background: '#f0f0f2' }}>
            {lights.map((k) => <span key={k} style={{ width: 16, height: 16, borderRadius: 8, background: k }} />)}
            <span style={{ ...text(20, color.muted), margin: '0 auto', padding: '9px 90px', borderRadius: 10, background: '#fff', transform: 'translateX(-35px)' }}>{brand.domain}</span>
          </div>
          <Split size={70} room={inner - 120} ink={color.ink} style={{ position: 'absolute', top: 106, width: '100%', textAlign: 'center', lineHeight: 1.12 }} second={onAccentIsWhite ? color.accent : color.dark} />
          <Img src={file(brand.screen)} style={{ position: 'absolute', left: 90, top: 470, width: inner - 180, maxWidth: 'none', borderRadius: 14, boxShadow: '0 0 0 1px #e5e5e5' }} />
        </div>
      </div>
      <div style={{ position: 'absolute', left: 145, top: y0 + h, width: 1630, height: 46, borderRadius: '4px 4px 40px 40px', background: 'linear-gradient(#d9d9dd, #8e8e94 45%, #4a4a4f)', boxShadow: 'inset 0 2px 0 #fff' }}><div style={{ margin: '0 auto', width: 250, height: 20, borderRadius: '0 0 16px 16px', background: '#77777d' }} /></div>
    </Fill>
  );
};
/** The headline on two lines of about the same length. */
const Split = ({ size, room, ink, second = ink, style }: { size: number; room: number; ink: string; second?: string; style?: CSSProperties }) => {
  const words = brand.headline.split(' ');
  const cut = words.map((_, i) => i + 1).slice(0, -1).sort((a, b) => Math.abs(words.slice(0, a).join(' ').length * 2 - brand.headline.length) - Math.abs(words.slice(0, b).join(' ').length * 2 - brand.headline.length))[0] ?? words.length;
  const lines = [words.slice(0, cut).join(' '), words.slice(cut).join(' ')];
  return <div style={{ ...type(Math.min(...lines.filter(Boolean).map((l) => fit(l, size, room))), ink), ...style }}>{lines[0]}<br /><span style={{ color: second }}>{lines[1]}</span></div>;
};
const Tagline = ({ f, g }: P) => (
  <Fill bg="#0b0b0d">
    <svg width="1920" height="1080" fill="#fff">
      {Array.from({ length: 48 * 27 }, (_, i) => {
        const [x, y] = [(i % 48) * 40 + 12, Math.floor(i / 48) * 40 + 12];
        return <rect key={i} x={x} y={y} width="16" height="16" rx="3" opacity={0.022 + 0.05 * Math.max(0, Math.sin(x / 260 + y / 190 - g / 14))} />;
      })}
    </svg>
    <At><div style={{ width: 400, height: 400, borderRadius: 200, background: `radial-gradient(${color.bright}59, #0000 68%)` }} /></At>
    <div style={{ ...type(fit(brand.name, 122, 1860 - CX - HALF - 42)), ...middle, left: CX + HALF + 42, top: CY }}>{brand.name}</div>
    <Split size={66} room={1880 - LEFT} ink="#fff" style={{ position: 'absolute', left: LEFT, top: 706, lineHeight: 1.5, opacity: progress(f, -6, 14) }} />
  </Fill>
);
const Ascii = ({ f, len, ascii }: P & { ascii: string[] }) => {
  const fill = Math.min(1, 1300 / (ascii.length * 17));
  return (
    <Fill bg={color.accent}>
      <pre style={{ position: 'absolute', left: CX, top: CY, margin: 0, transform: `translate(-50%, -50%) scale(${fill * (0.85 + travel(f, 0, len * 1.5))})`, fontFamily: mono, fontWeight: 700, fontSize: 17, lineHeight: '17px', color: onAccentIsWhite ? color.soft : color.dark, maskImage: 'radial-gradient(34% 30% at 50% 50%, #0000 55%, #000)' }}>{ascii.join('\n')}</pre>
      <At y={CY + 185}><div style={{ width: 1240, height: 220, background: `radial-gradient(closest-side, ${color.accent} 62%, #0000)` }} /></At>
      <At y={CY + 185} style={type(fit(brand.shout, 104, 1700), color.on)}>{brand.shout}</At>
    </Fill>
  );
};
const CARD = { w: 252, h: 336, gap: 14 };
const skins = [{ bg: color.pale, ink: color.deep }, { bg: color.accent, ink: color.on }, { bg: color.dark, ink: color.soft }];
const ripple = (ink: string, w: number) => <svg width={w} height="34" fill="none" stroke={ink} strokeWidth="3">{[6, 17, 28].map((y) => <path key={y} d={`M0 ${y}${`q${w / 48} -9 ${w / 24} 0t${w / 24} 0`.repeat(12)}`} />)}</svg>;
const Cards = ({ f }: P) => {
  const dark = f >= CARDS_DARK;
  return (
    <Fill bg={dark ? color.night : color.deep}>
      {[-1, 0, 1].map((r) => Array.from({ length: 13 }, (_, i) => {
        const k = i - 6;
        const centre = r === 0 && k === 0;
        const x = CX + (k + (r ? 0.5 : 0)) * (CARD.w + CARD.gap) + (centre ? 0 : f * 3 - 20);
        const y = CY + r * (CARD.h + CARD.gap);
        const roll = random(`${r}${i}${Math.floor(f / 4)}`);
        const skin = centre ? { bg: dark ? '#151517' : color.accent, ink: dark ? '#55555a' : color.dark } : skins[Math.floor(roll * 3)];
        if (r === 0 && !centre && Math.abs(x - CX) < CARD.w * 0.9) return null;
        if (dark && !centre && roll > 0.42) {
          return roll > 0.78 ? null : <At key={`${r}${i}`} x={x} y={y}>{roll > 0.6 ? ripple(roll > 0.7 ? color.bright : '#77777d', 200) : <span style={{ ...text(fit(brand.words[i % 4], 42, 190), color.night, 600), padding: '12px 24px', background: roll > 0.5 ? color.bright : '#8e8e93' }}>{brand.words[i % 4]}</span>}</At>;
        }
        return (
          <At key={`${r}${i}`} x={x} y={y} style={{ width: CARD.w, height: CARD.h, borderRadius: 18, background: skin.bg, boxShadow: `inset 0 0 0 8px ${skin.bg}, inset 0 0 0 11px ${skin.ink}66` }}>
            <div style={{ ...text(22, skin.ink, 600), display: 'flex', justifyContent: 'space-between', padding: '26px 28px 0' }}><span>{brand.name}</span><span>{String(((i * 3 + r + 1) % 11) + 1).padStart(2, '0')}</span></div>
            {!centre && <Tile icon={brand.icons[(i * 2 + r + 1) % brand.icons.length]} size={184} bg="none" ink={skin.ink} style={{ margin: '14px auto 0', boxShadow: 'none' }} />}
            <div style={{ position: 'absolute', left: 28, bottom: 24 }}>{ripple(skin.ink, CARD.w - 56)}</div>
          </At>
        );
      }))}
    </Fill>
  );
};
const TILE = { w: 600, h: 390, gap: 22 };
const Frame = ({ bg, children }: { bg: string; children: ReactNode }) => <div style={{ width: TILE.w, height: TILE.h, borderRadius: 20, overflow: 'hidden', position: 'relative', flexShrink: 0, background: bg }}>{children}</div>;
const Strips = ({ f }: P) => {
  const run = 620 * (1 - progress(f, 0, 34)); // fast in, then settling
  const smear = Math.min(14, run / 24);
  const shots = brand.shots.map((s) => <Frame key={s} bg="#fff"><Img src={file(s)} style={{ width: '100%', maxWidth: 'none' }} /></Frame>);
  const poster = <Frame key="logo" bg={color.deep}><Hills /><At x={300} y={195}><Mark size={Math.min(200, 300 / ratio)} on="dark" /></At></Frame>;
  const reel = [...shots.slice(0, 2), poster, ...shots.slice(2)];
  const long = Array.from({ length: 10 }, (_, i) => i);
  return (
    <Fill bg={color.accent}>
      <svg width="0" height="0"><filter id="smear" x="-5%" width="110%"><feGaussianBlur stdDeviation={`${smear.toFixed(1)} 0`} /></filter></svg>
      {[-1, 1].map((side) => (
        <div key={side} style={{ position: 'absolute', top: side < 0 ? -34 : 774, left: side < 0 ? -420 - run - f : -760 + run + f, display: 'flex', gap: TILE.gap, filter: smear > 0.4 ? 'url(#smear)' : undefined }}>
          {long.map((i) => <div key={i} style={{ display: 'contents' }}>{reel[(i + (side < 0 ? 0 : 2)) % reel.length]}</div>)}
        </div>
      ))}
      <At y={CY + 150} style={type(fit(brand.headline, 84, 1780), color.on)}>{brand.headline}</At>
    </Fill>
  );
};
const NAME_GAP = 36;
const nameSize = () => fit(brand.name, 132, 1300);
const slide = (f: number) => travel(f, 2, 26) * ((widthOf(brand.name, nameSize()) * 0.97 + NAME_GAP) / 2);
const Name = ({ f }: P) => (
  <Fill bg={color.night}>
    <div style={{ ...type(nameSize()), ...middle, lineHeight: 1.4, left: CX + HALF + NAME_GAP - slide(f), top: CY, clipPath: `inset(0 ${(1 - travel(f, 2, 26)) * 100}% 0 0)` }}>{brand.name}</div>
    <At y={CY + 166} style={{ ...text(fit(brand.footer, 48, 1500, brand.fonts.body, 500), color.bright), opacity: progress(f, 26, 20) }}>{brand.footer}</At>
  </Fill>
);

const words = brand.words.map((w, i) => () => <Lockup bg={[color.accent, color.night, color.canvas, color.accent][i]} ink={[color.on, '#fff', color.ink, color.on][i]}>{w}</Lockup>);
const Dawn = () => <Fill bg={DAWN} />;
/** Each scene, and what the pinned logo stands on there. null: the scene shows the logo in that spot itself. */
const scenes: Record<SceneId, [scene: (p: P & { ascii: string[] }) => ReactNode, on: Ground | null]> = {
  build: [Build, null], dawn: [Dawn, 'accent'], field: [Field, 'light'], chips: [Chips, 'light'], night: [() => <Lockup bg={color.night}>{brand.name}</Lockup>, 'dark'], keys: [Keys, 'accent'],
  wave: [Wave, 'dark'], marquee: [Marquee, 'accent'], lines: [Lines, 'dark'], word1: [words[0], 'accent'], word2: [words[1], 'dark'], word3: [words[2], 'light'], word4: [words[3], 'accent'],
  waveBright: [(p) => <Wave {...p} bright />, 'accent'], hills: [({ f, len }) => <Fill bg={color.deep}><Hills zoom={1.01 + (0.02 * f) / len} /></Fill>, 'dark'], words: [Words, 'accent'], orbit: [Orbit, 'dark'],
  terminal: [Terminal, 'dark'], list: [List, 'dark'], ends: [() => <Lockup bg={color.accent} ink={color.on}>{brand.ends}</Lockup>, 'accent'], dock: [Dock, null], phone: [Phone, null], dawnAgain: [Dawn, 'accent'],
  closeup: [Closeup, 'accent'], laptop: [Laptop, 'light'], tagline: [Tagline, 'dark'], ascii: [Ascii, 'accent'], cards: [Cards, 'dark'], strips: [Strips, 'accent'], name: [Name, 'dark'],
};

export function Hook() {
  const g = useCurrentFrame();
  const [handle] = useState(() => delayRender('Loading the brand'));
  const [ascii, setAscii] = useState<string[] | null>(null);
  useEffect(() => { Promise.all([fetch(file('ascii.json')).then((r) => r.json()), fontsReady]).then(([rows]) => setAscii(rows)); }, []);
  useEffect(() => { if (ascii) continueRender(handle); }, [ascii, handle]);
  if (!ascii) return null; // sizes are measured, so nothing is drawn before the fonts are in
  const { id, at, end } = cuts.find((k) => g < k.end) ?? cuts[cuts.length - 1];
  const p = { f: g - at, g, len: end - at };
  const [Scene, on] = scenes[id];
  const cardsLit = id === 'cards' && p.f < CARDS_DARK;
  return (
    <AbsoluteFill style={{ background: '#000' }}>
      <Scene {...p} ascii={ascii} />
      {on && <At x={id === 'name' ? CX - slide(p.f) : CX}><Mark size={id === 'laptop' ? MARK_H * 0.72 : MARK_H} on={cardsLit ? 'accent' : on} /></At>}
      {brand.sound && <Audio src={file(brand.sound)} volume={(k) => Math.min(1, (total - k) / 12)} />}
    </AbsoluteFill>
  );
}
