let audioCtx: AudioContext | null = null;

function getCtx(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  const Ctx =
    window.AudioContext ||
    (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!Ctx) return null;
  if (!audioCtx) {
    audioCtx = new Ctx();
  }
  if (audioCtx.state === 'suspended') {
    audioCtx.resume().catch(() => {});
  }
  return audioCtx;
}

export function playDefenseSound(kind: 'safe' | 'warning' | 'critical', enabled: boolean): void {
  if (!enabled) return;
  const ctx = getCtx();
  if (!ctx) return;
  const now = ctx.currentTime;

  const playTone = (freq: number, start: number, duration: number, type: OscillatorType, gainVal: number) => {
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = type;
    osc.frequency.setValueAtTime(freq, start);
    gain.gain.setValueAtTime(0.0001, start);
    gain.gain.exponentialRampToValueAtTime(gainVal, start + 0.015);
    gain.gain.exponentialRampToValueAtTime(0.0001, start + duration);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(start);
    osc.stop(start + duration + 0.02);
  };

  if (kind === 'safe') {
    playTone(523.25, now, 0.16, 'sine', 0.08); // C5
    playTone(659.25, now + 0.08, 0.18, 'sine', 0.08); // E5
    playTone(783.99, now + 0.16, 0.28, 'sine', 0.09); // G5
  } else if (kind === 'warning') {
    playTone(392.0, now, 0.14, 'triangle', 0.06);
    playTone(349.23, now + 0.12, 0.18, 'triangle', 0.05);
  } else {
    playTone(220.0, now, 0.16, 'sawtooth', 0.045);
    playTone(174.61, now + 0.11, 0.24, 'sawtooth', 0.045);
  }
}
