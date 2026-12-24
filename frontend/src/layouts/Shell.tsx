import { Activity, Bot, Boxes, FileSearch, Fingerprint, FolderLock, LayoutDashboard, List, ScrollText, Settings, Shield, Siren, TriangleAlert, Waypoints } from "lucide-react";
import { ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { Logo } from "../components/Logo";

const commandCentre = { to: "/", label: "Command Centre", icon: LayoutDashboard, end: true };

const items = [
  { to: "/analysis", label: "Analysis Lab", icon: FileSearch },
  { to: "/investigations", label: "Investigations", icon: List },
  { to: "/integrity", label: "File Integrity", icon: Fingerprint },
  { to: "/sandbox", label: "Sandbox", icon: Boxes },
  { to: "/evidence", label: "Evidence Vault", icon: FolderLock },
  { to: "/intelligence", label: "Intelligence", icon: Waypoints },
  { to: "/incidents", label: "Incidents", icon: TriangleAlert },
  { to: "/ai", label: "AI Analyst", icon: Bot },
  { to: "/reports", label: "Reports", icon: ScrollText },
  { to: "/audit", label: "Audit Trail", icon: Shield },
];

const secondary = [
  { to: "/supply", label: "Supply Chain", icon: Activity },
  { to: "/validation", label: "Validation", icon: Siren },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function Shell({ username, statusLabel, children }: { username: string; statusLabel: string; children: ReactNode }) {
  return (
    <div className="min-h-full bg-ink p-3 text-slate-100 md:p-4">
      <div className="mx-auto flex h-[calc(100vh-1.5rem)] max-w-[1440px] flex-col overflow-hidden rounded-2xl border border-line bg-console shadow-console md:h-[calc(100vh-2rem)]">
        <header className="flex items-center justify-between gap-3 border-b border-line px-5 py-3">
          <Logo />
          <NavLink to={commandCentre.to} end className={({ isActive }) => `rounded-lg px-3 py-1 text-sm ${isActive ? "bg-[#123f38] text-teal" : "text-slate-200 hover:bg-white/5"}`}>
            Command Centre
          </NavLink>
          <div className={`flex items-center gap-2 text-xs tracking-[0.16em] ${statusLabel === "ONLINE" ? "text-teal" : statusLabel === "LIMITED" ? "text-amber" : "text-critical"}`}>
            <span className={`h-2 w-2 rounded-full ${statusLabel === "ONLINE" ? "bg-teal" : statusLabel === "LIMITED" ? "bg-amber" : "bg-critical"}`} />
            {statusLabel}
          </div>
        </header>
        <div className="flex items-center gap-2 border-b border-line px-3 py-2 md:hidden">
          <NavLink to={commandCentre.to} end className={({ isActive }) => `shrink-0 whitespace-nowrap rounded-full px-3 py-1 text-xs ${isActive ? "bg-[#123f38] text-teal" : "text-slate-300"}`}>
            Command Centre
          </NavLink>
          <div className="flex gap-2 overflow-auto">
            {[...items, ...secondary].map((item) => (
              <NavLink key={item.to} to={item.to} className={({ isActive }) => `whitespace-nowrap rounded-full px-3 py-1 text-xs ${isActive ? "bg-[#123f38] text-teal" : "text-slate-300"}`}>
                {item.label}
              </NavLink>
            ))}
          </div>
        </div>
        <div className="flex min-h-0 flex-1">
          <aside className="hidden w-[232px] shrink-0 flex-col border-r border-line px-3 py-4 md:flex">
            <NavLink to={commandCentre.to} end className={({ isActive }) => `mb-3 flex items-center gap-3 rounded-lg px-3 py-2 text-sm ${isActive ? "bg-[#123f38] text-teal" : "text-slate-100 hover:bg-white/5"}`}>
              <commandCentre.icon size={16} />
              Command Centre
            </NavLink>
            <div className="px-3 pb-3 text-[10px] tracking-[0.2em] text-faint">WORKSPACE</div>
            <nav className="min-h-0 space-y-1 overflow-auto">
              {items.map((item) => (
                <NavLink key={item.to} to={item.to} className={({ isActive }) => `flex items-center gap-3 rounded-lg px-3 py-2 text-sm ${isActive ? "bg-[#123f38] text-teal" : "text-slate-300 hover:bg-white/5"}`}>
                  <item.icon size={16} />
                  {item.label}
                </NavLink>
              ))}
            </nav>
            <div className="mt-6 px-3 pb-2 text-[10px] tracking-[0.2em] text-faint">PLATFORM</div>
            <nav className="space-y-1">
              {secondary.map((item) => (
                <NavLink key={item.to} to={item.to} className={({ isActive }) => `flex items-center gap-3 rounded-lg px-3 py-2 text-sm ${isActive ? "bg-[#123f38] text-teal" : "text-slate-300 hover:bg-white/5"}`}>
                  <item.icon size={16} />
                  {item.label}
                </NavLink>
              ))}
            </nav>
            <div className="mt-auto px-3 text-xs text-faint">{username}</div>
          </aside>
          <div className="flex min-w-0 flex-1 flex-col">
            <main className="min-h-0 flex-1 overflow-auto px-5 py-5 md:px-7">
              {children}
            </main>
            <footer className="flex items-center justify-between border-t border-line px-5 py-3 text-[11px] tracking-[0.14em] text-faint">
              <span>AEGIS SECURITY // SECURITY OPERATIONS</span>
              <span className="text-teal">DETECT. ANALYSE. DEFEND.</span>
            </footer>
          </div>
        </div>
      </div>
    </div>
  );
}
