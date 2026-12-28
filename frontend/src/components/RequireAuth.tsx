import type { ReactNode } from "react";
import { useAuth } from "../auth/AuthContext";
import GoTo from "./GoTo";
import AddPasskeyGate from "./auth/AddPasskeyGate";

export default function RequireAuth({ children }: { children: ReactNode }) {
  const { user, isLoading, refetch } = useAuth();

  if (isLoading) return <p className="muted" style={{ padding: "2rem" }}>Loading…</p>;
  if (!user) return <GoTo path="/login" />;
  if (user.needs_passkey) return <AddPasskeyGate realm="/auth" onAdded={refetch} />;
  return <>{children}</>;
}
