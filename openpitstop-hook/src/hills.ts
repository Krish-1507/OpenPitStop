import { random } from 'remotion';
import { color, mix } from './brand';

// Hills painted in code on a small canvas and dithered to tints of the brand colour, so they scale up as crisp pixels.
const [W, H] = [960, 540];
const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
const SKY = [color.darkest, color.deep, color.dark, color.accent, color.bright, color.soft, color.pale];
const HILLS = [[mix(color.accent, '#000000', 0.2), color.bright], [color.dark, mix(color.accent, '#000000', 0.12)], [color.deep, mix(color.accent, '#000000', 0.3)], [color.darkest, color.deep, color.dark]];
const ridge = [
  (x: number) => 292 + 34 * Math.sin(x / 88) + 22 * Math.sin(x / 41 + 2) + 5 * Math.sin(x / 9),
  (x: number) => 344 + 42 * Math.sin(x / 130 + 1.4) + 12 * Math.sin(x / 37) + 4 * Math.sin(x / 8),
  (x: number) => 402 + 36 * Math.sin(x / 160 + 3.4) + 9 * Math.sin(x / 48),
  (x: number) => 462 + 24 * Math.sin(x / 190 + 0.6) - 16 * random(`tree${Math.floor(x / 3)}`),
];
let url: string | undefined;
export function hills() {
  if (url) return url;
  const canvas = Object.assign(document.createElement('canvas'), { width: W, height: H });
  const g = canvas.getContext('2d')!;
  const px = (x: number, y: number, fill: string) => { g.fillStyle = fill; g.fillRect(x, y, 1, 1); };
  const pick = (ramp: string[], v: number, x: number, y: number) => {
    const t = Math.min(0.999, Math.max(0, v)) * (ramp.length - 1);
    return ramp[Math.floor(t) + (t % 1 > (BAYER[(y % 4) * 4 + (x % 4)] + 0.5) / 16 ? 1 : 0)];
  };
  const sun = { x: 680, y: 210, r: 46 };
  for (let x = 0; x < W; x++) {
    for (let y = 0; y < H; y++) {
      const hill = ridge.reduce((top, r, n) => (y >= r(x) ? n : top), -1);
      const far = Math.hypot(x - sun.x, y - sun.y);
      if (hill >= 0) px(x, y, pick(HILLS[hill], 1 - (y - ridge[hill](x)) / (hill === 3 ? 110 : 80), x, y));
      else if (far < sun.r) px(x, y, '#ffffff');
      else px(x, y, pick(SKY, y / 500 + 0.3 * Math.max(0, 1 - far / 160), x, y));
    }
  }
  for (let i = 0; i < 110; i++) px(Math.round(random(`sx${i}`) * W), Math.round(random(`sy${i}`) * 180), color.pale);
  url = canvas.toDataURL();
  return url;
}
