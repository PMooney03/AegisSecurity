export function Logo({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-3">
      <svg viewBox="0 0 32 32" className="h-9 w-9 shrink-0" aria-hidden="true">
        <path d="M16 2.5 27.5 7.2v8.4c0 6.6-4.4 11.2-11.5 13.9C8.9 26.8 4.5 22.2 4.5 15.6V7.2L16 2.5Z" fill="#10241f" stroke="#2ee6c8" strokeWidth="1.4" />
        <path d="M10 12.2h11.2L12.2 20.4H23" fill="none" stroke="#2ee6c8" strokeWidth="1.7" strokeLinejoin="round" />
      </svg>
      {!compact && (
        <div>
          <div className="text-[15px] font-semibold tracking-[0.12em] text-white">AEGIS SECURITY</div>
          <div className="text-[9px] tracking-[0.18em] text-faint">SECURITY INTELLIGENCE PLATFORM</div>
        </div>
      )}
    </div>
  );
}
