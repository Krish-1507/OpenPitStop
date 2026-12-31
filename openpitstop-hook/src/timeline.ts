// The cut list, in frames at 30 fps, shown at 60. Scenes only get longer, like a wheel slowing down, until the name lands.
const at30 = {
  build: 0, dawn: 2, field: 4, chips: 6, night: 8, keys: 10, wave: 12, marquee: 14, lines: 16,
  word1: 19, word2: 22, word3: 25, word4: 29, waveBright: 33, hills: 37, words: 42, orbit: 47, terminal: 52, list: 58, ends: 65,
  dock: 72, phone: 80, dawnAgain: 89, closeup: 98, laptop: 109, tagline: 120, ascii: 133, cards: 146, strips: 161, name: 177,
};
export type SceneId = keyof typeof at30;
const ids = Object.keys(at30) as SceneId[];
export const FPS = 60;
export const total = 211 * 2;
export const cuts = ids.map((id, i) => ({ id, at: at30[id] * 2, end: i + 1 < ids.length ? at30[ids[i + 1]] * 2 : total }));
export const CARDS_DARK = (154 - at30.cards) * 2; // the wall of cards goes dark this far in
