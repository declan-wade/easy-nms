import { useState } from "react";
import { api, type User } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Button, Card, ErrorText, Field, Input } from "@/components/ui";

function Shell({ title, subtitle, children }: { title: string; subtitle: string; children: React.ReactNode }) {
  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <Card className="w-full max-w-sm p-6">
        <div className="mb-5 flex items-center gap-2">
          <img src="/favicon.svg" className="h-8 w-8" alt="" />
          <div>
            <h1 className="font-semibold">{title}</h1>
            <p className="text-xs text-zinc-500">{subtitle}</p>
          </div>
        </div>
        {children}
      </Card>
    </div>
  );
}

export function Setup() {
  const { setSession } = useAuth();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  return (
    <Shell title="Welcome to easy-nms" subtitle="Create the admin account to get started">
      <form
        className="space-y-3"
        onSubmit={async (e) => {
          e.preventDefault();
          if (password !== confirm) return setErr(new Error("Passwords do not match"));
          setBusy(true);
          setErr(null);
          try {
            const r = await api<{ user: User; csrf: string }>("/setup", { body: { username, password } });
            setSession(r.user, r.csrf);
          } catch (e) {
            setErr(e);
          } finally {
            setBusy(false);
          }
        }}
      >
        <Field label="Username">
          <Input value={username} onChange={(e) => setUsername(e.target.value)} autoFocus />
        </Field>
        <Field label="Password" hint="At least 10 characters">
          <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
        <Field label="Confirm password">
          <Input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </Field>
        <ErrorText error={err} />
        <Button className="w-full" disabled={busy}>
          Create account
        </Button>
      </form>
    </Shell>
  );
}

export function Login() {
  const { setSession } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needTotp, setNeedTotp] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  return (
    <Shell title="easy-nms" subtitle="Sign in">
      <form
        className="space-y-3"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setErr(null);
          try {
            const r = await api<{ user: User; csrf: string }>("/auth/login", { body: { username, password, totp: totp || undefined } });
            setSession(r.user, r.csrf);
          } catch (e: any) {
            if (e?.body?.totp_required) setNeedTotp(true);
            setErr(e);
          } finally {
            setBusy(false);
          }
        }}
      >
        <Field label="Username">
          <Input value={username} onChange={(e) => setUsername(e.target.value)} autoFocus autoComplete="username" />
        </Field>
        <Field label="Password">
          <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
        </Field>
        {needTotp && (
          <Field label="Authenticator code">
            <Input value={totp} onChange={(e) => setTotp(e.target.value)} inputMode="numeric" autoComplete="one-time-code" autoFocus />
          </Field>
        )}
        <ErrorText error={err} />
        <Button className="w-full" disabled={busy}>
          Sign in
        </Button>
      </form>
    </Shell>
  );
}
