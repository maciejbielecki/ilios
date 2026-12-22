import { useMemo } from 'react';
import { qrMatrix } from '../lib/qr';

const QUIET = 4;

/** `text` as a QR code, drawn in the browser. Always dark on white: scanners need that in the dark theme too. */
export function QrCode({ text, label }: { text: string; label: string }) {
  const m = useMemo(() => qrMatrix(text), [text]);
  if (!m) return null;
  const size = m.length + 2 * QUIET;
  const path = m.flatMap((row, y) => row.map((dark, x) => (dark ? `M${x + QUIET} ${y + QUIET}h1v1h-1z` : ''))).join('');
  return (
    <svg className="qr-code" role="img" aria-label={label} viewBox={`0 0 ${size} ${size}`} shapeRendering="crispEdges">
      <rect width={size} height={size} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}
