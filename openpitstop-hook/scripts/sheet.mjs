// One picture with the middle frame of every scene, to check the film by eye. Needs ffmpeg. Usage: npm run sheet
import { execFileSync } from 'node:child_process';
import { cuts } from '../src/timeline.ts';
const frames = cuts.map((c) => (c.id === 'name' ? c.end - 1 : Math.floor((c.at + c.end) / 2)));
execFileSync('ffmpeg', ['-v', 'error', '-y', '-i', 'out/hook.mp4', '-vf', `select='${frames.map((n) => `eq(n,${n})`).join('+')}',scale=480:-1,tile=5x6:padding=4`, '-fps_mode', 'passthrough', '-frames:v', '1', 'out/sheet.png'], { stdio: 'inherit' });
console.log(`out/sheet.png: ${cuts.map((c) => c.id).join(', ')}`);
