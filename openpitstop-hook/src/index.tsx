import { Composition, registerRoot } from 'remotion';
import { Hook } from './Hook';
import { FPS, total } from './timeline';

registerRoot(() => <Composition id="Hook" component={Hook} fps={FPS} durationInFrames={total} width={1920} height={1080} />);
