import { Easing, interpolate } from 'remotion';

const ramp = (easing: (t: number) => number) => (frame: number, start: number, length: number) => interpolate(frame, [start, start + length], [0, 1], { easing, extrapolateLeft: 'clamp', extrapolateRight: 'clamp' });
export const progress = ramp(Easing.bezier(0.23, 1, 0.32, 1)); // entrances
export const travel = ramp(Easing.bezier(0.77, 0, 0.175, 1)); // movement on screen
