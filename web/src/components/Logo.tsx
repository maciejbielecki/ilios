// The official ILIOS logo (web/public/ilios-logo.svg), used unmodified. It is
// black on white, so it always sits on its own white tile in both themes.


export function Logo({ size = 32, wordmark = false }: { size?: number; wordmark?: boolean }) {
  return (
    <span className="logo">
      <span className="logo-tile" style={{ width: size, height: size }}>
        <img src="/ilios-logo.svg" alt={wordmark ? '' : 'ILIOS'} width={size} height={size} draggable={false} />
      </span>
      {wordmark ? <span className="logo-word">ILIOS</span> : null}
    </span>
  );
}
