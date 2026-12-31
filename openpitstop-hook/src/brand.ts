import { continueRender, delayRender, staticFile } from 'remotion';
import json from './brand.json';

/** Everything the film shows. scripts/brand.mjs writes it from the website, then the words are edited by hand. */
export type Brand = {
  name: string; domain: string; accent: string; dark: boolean; // dark: the site has a dark background
  logo: { from: string; kind: 'flat' | 'detailed' | 'badge'; light: boolean; ratio: number };
  phoneLogo: { x: number; y: number } | null; // the logo's centre on the phone screenshot, in points
  fonts: { display: string; body: string; weight: number; faces: { family: string; file: string; weight: string }[] };
  headline: string; shout: string; footer: string;
  intro: string[]; prompt: string; chips: string[]; keys: string[]; words: string[]; topics: string[]; ends: string; command: string;
  rows: { title: string; text: string; icon: string }[];
  icons: string[]; // lucide icon names, or picture files in public/brand
  shots: string[]; screen: string; closeup: string; // the screenshots in the strips, on the laptop and in the close-up
  sound: string | null; // a file in public/brand
};
export const brand = json as unknown as Brand;
export const file = (name: string) => staticFile(`brand/${name}`);
const counts: [keyof Brand, number][] = [['intro', 3], ['chips', 3], ['keys', 2], ['words', 4], ['topics', 8], ['rows', 4], ['icons', 9]];
for (const [key, n] of counts) if ((brand[key] as unknown[]).length !== n) throw new Error(`brand.json: "${key}" needs exactly ${n} entries`);

const parse = (hex: string) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
if (brand.accent.length !== 7 || parse(brand.accent).some(Number.isNaN)) throw new Error('brand.json: "accent" must look like #e7124d');
/** a moved towards b by t. */
export const mix = (a: string, b: string, t: number) => `#${parse(a).map((v, i) => Math.round(v + (parse(b)[i] - v) * t).toString(16).padStart(2, '0')).join('')}`;
const luminance = (hex: string) => parse(hex).map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)).reduce((n, v, i) => n + v * [0.2126, 0.7152, 0.0722][i], 0);

const a = brand.accent;
export const onAccentIsWhite = 1.05 / (luminance(a) + 0.05) > 2.4;
/** One brand colour, its tints and shades, black and white. */
export const color = {
  accent: a, on: onAccentIsWhite ? '#ffffff' : '#0a0a0b',
  darkest: mix(a, '#000000', 0.9), deep: mix(a, '#000000', 0.68), dark: mix(a, '#000000', 0.38),
  bright: mix(a, '#ffffff', 0.32), soft: mix(a, '#ffffff', 0.6), pale: mix(a, '#ffffff', 0.86),
  night: '#0a0a0b', canvas: '#fafafa', ink: '#1b1b1d', muted: '#666666', faint: '#8a8a8f', line: '#e5e5e5',
};
export const stack = (family: string) => `"${family}", Inter, -apple-system, "Helvetica Neue", Arial, sans-serif`;
export const mono = 'ui-monospace, Menlo, Consolas, monospace';

const wait = delayRender('Loading the fonts');
export const fontsReady = Promise.all(brand.fonts.faces.map(async (f) => document.fonts.add(await new FontFace(f.family, `url(${file(f.file)})`, { weight: f.weight }).load()))).then(() => continueRender(wait));

const pen = document.createElement('canvas').getContext('2d')!;
/** The largest size up to `size` at which the text fits in `room` pixels. */
export function fit(text: string, size: number, room: number, family = brand.fonts.display, weight = brand.fonts.weight) {
  pen.font = `${weight} 100px ${stack(family)}`;
  return Math.min(size, (room / pen.measureText(text).width) * 100);
}
export const widthOf = (text: string, size: number) => { pen.font = `${brand.fonts.weight} ${size}px ${stack(brand.fonts.display)}`; return pen.measureText(text).width; };
