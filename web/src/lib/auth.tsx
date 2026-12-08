import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, setCsrf, type User } from "./api";

interface AuthState {
  loading: boolean;
  needsSetup: boolean;
  user: User | null;
  refresh: () => Promise<void>;
  setSession: (u: User, csrf: string) => void;
  logout: () => Promise<void>;
}

const Ctx = createContext<AuthState>(null!);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [needsSetup, setNeedsSetup] = useState(false);
  const [user, setUser] = useState<User | null>(null);

  const refresh = useCallback(async () => {
    try {
      const s = await api<{ needs_setup: boolean }>("/setup/status");
      setNeedsSetup(s.needs_setup);
      if (!s.needs_setup) {
        try {
          const me = await api<{ user: User; csrf: string }>("/auth/me");
          setCsrf(me.csrf);
          setUser(me.user);
        } catch {
          setUser(null);
        }
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
    const h = () => setUser(null);
    window.addEventListener("easynms:unauthorized", h);
    return () => window.removeEventListener("easynms:unauthorized", h);
  }, [refresh]);

  const setSession = (u: User, csrf: string) => {
    setCsrf(csrf);
    setUser(u);
    setNeedsSetup(false);
  };

  const logout = async () => {
    await api("/auth/logout", { method: "POST" }).catch(() => {});
    setCsrf("");
    setUser(null);
  };

  return <Ctx.Provider value={{ loading, needsSetup, user, refresh, setSession, logout }}>{children}</Ctx.Provider>;
}

export const useAuth = () => useContext(Ctx);
export const useIsAdmin = () => useAuth().user?.role === "admin";
