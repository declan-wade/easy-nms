import { useState } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Bell, LayoutDashboard, List, LogOut, Moon, Radar, ScrollText, Server, Settings, Sun, Search } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { cn } from "@/lib/utils";

const nav = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/devices", label: "Devices", icon: Server },
  { to: "/alerts", label: "Alerts", icon: Bell },
  { to: "/events", label: "Events", icon: List },
  { to: "/logs", label: "Logs", icon: ScrollText },
  { to: "/discovery", label: "Discovery", icon: Radar },
  { to: "/settings", label: "Settings", icon: Settings },
];

function ThemeToggle() {
  const [dark, setDark] = useState(document.documentElement.classList.contains("dark"));
  return (
    <button
      className="cursor-pointer rounded-md p-2 text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800"
      title="Toggle dark mode"
      onClick={() => {
        const d = !dark;
        document.documentElement.classList.toggle("dark", d);
        localStorage.setItem("theme", d ? "dark" : "light");
        setDark(d);
      }}
    >
      {dark ? <Sun size={16} /> : <Moon size={16} />}
    </button>
  );
}

export function Layout({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const { data: alerts } = useQuery({ queryKey: ["alerts", "open"], queryFn: () => api<any[]>("/alerts?open=1"), refetchInterval: 60_000 });
  const { data: meta } = useQuery({ queryKey: ["meta"], queryFn: () => api<any>("/meta"), refetchInterval: 60_000 });
  const firing = alerts?.filter((a) => a.state === "firing").length ?? 0;

  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-52 shrink-0 flex-col border-r border-zinc-200 bg-white md:flex dark:border-zinc-800 dark:bg-zinc-900">
        <div className="flex items-center gap-2 px-4 py-4">
          <img src="/favicon.svg" className="h-7 w-7" alt="" />
          <span className="font-semibold">easy-nms</span>
        </div>
        <nav className="flex-1 space-y-0.5 px-2">
          {nav.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.end}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm",
                  isActive ? "bg-brand-50 font-medium text-brand-700 dark:bg-brand-700/20 dark:text-brand-500" : "text-zinc-600 hover:bg-zinc-100 dark:text-zinc-400 dark:hover:bg-zinc-800",
                )
              }
            >
              <n.icon size={16} />
              <span className="flex-1">{n.label}</span>
              {n.to === "/alerts" && firing > 0 && <span className="rounded-full bg-red-600 px-1.5 text-xs text-white">{firing}</span>}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-zinc-200 p-3 text-xs text-zinc-500 dark:border-zinc-800">
          {meta && !meta.metrics_ok && <div className="mb-2 rounded bg-amber-100 p-2 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300">Metrics store unreachable: graphs unavailable</div>}
          <div className="flex items-center justify-between">
            <span className="truncate">
              {user?.username} <span className="text-zinc-400">({user?.role})</span>
            </span>
            <div className="flex">
              <ThemeToggle />
              <button className="cursor-pointer rounded-md p-2 hover:bg-zinc-100 dark:hover:bg-zinc-800" title="Log out" onClick={logout}>
                <LogOut size={16} />
              </button>
            </div>
          </div>
          <div className="mt-1 text-zinc-400">{meta?.version}</div>
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex items-center gap-3 border-b border-zinc-200 bg-white/80 px-4 py-2 backdrop-blur md:px-6 dark:border-zinc-800 dark:bg-zinc-900/80">
          <nav className="flex gap-1 overflow-x-auto md:hidden">
            {nav.map((n) => (
              <NavLink key={n.to} to={n.to} end={n.end} className="rounded p-2 text-zinc-600 dark:text-zinc-400" title={n.label}>
                <n.icon size={18} />
              </NavLink>
            ))}
          </nav>
          <form
            className="relative ml-auto w-full max-w-xs"
            onSubmit={(e) => {
              e.preventDefault();
              navigate(`/devices?q=${encodeURIComponent(q)}`);
            }}
          >
            <Search size={14} className="absolute left-2.5 top-2.5 text-zinc-400" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search devices"
              className="h-8 w-full rounded-md border border-zinc-300 bg-white pl-8 pr-2 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500 dark:border-zinc-700 dark:bg-zinc-950"
            />
          </form>
          <div className="md:hidden">
            <ThemeToggle />
          </div>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 p-4 md:p-6">{children}</main>
      </div>
    </div>
  );
}
