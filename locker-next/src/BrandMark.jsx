export default function BrandMark({ className = '' }) {
  return (
    <img
      className={`brand-mark-asset ${className}`.trim()}
      src="/favicon-96x96.png?v=3"
      alt=""
      aria-hidden="true"
      decoding="async"
    />
  )
}
