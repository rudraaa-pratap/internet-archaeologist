export function formatElapsed(elapsedMs: number | null): string {
  if (elapsedMs === null) {
    return 'Not started';
  }
  const totalSeconds = Math.max(0, elapsedMs) / 1000;
  if (totalSeconds < 60) {
    return `${totalSeconds.toFixed(1)} s`;
  }
  const wholeSeconds = Math.floor(totalSeconds);
  const minutes = Math.floor(wholeSeconds / 60);
  const seconds = wholeSeconds % 60;
  return `${minutes}m ${seconds.toString().padStart(2, '0')}s`;
}
