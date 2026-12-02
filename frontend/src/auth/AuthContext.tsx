import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, setActiveOrganizationId } from "../api/client";

type User = { username: string; role: string };
type Organization = { organizationId: string; name: string; role: string };

type AuthState = {
  user: User | null;
  loading: boolean;
  organizations: Organization[];
  activeOrganizationId: string | null;
  organizationError: string | null;
  mfaSetupRequired: boolean;
  login: (username: string, password: string, mfaCode?: string) => Promise<void>;
  registerOrganization: (organizationName: string, username: string, password: string) => Promise<void>;
  beginMfaEnrollment: (password: string) => Promise<{ secret: string; provisioningUri: string }>;
  confirmMfaEnrollment: (code: string) => Promise<void>;
  logout: () => Promise<void>;
  switchOrganization: (id: string) => void;
};

const AuthContext = createContext<AuthState | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [activeOrganizationId, setActiveOrganization] = useState<string | null>(
    localStorage.getItem("idsf_active_organization_id"),
  );
  const [organizationError, setOrganizationError] = useState<string | null>(null);
  const [mfaSetupRequired, setMfaSetupRequired] = useState(false);
  const userRef = useRef(user);
  userRef.current = user;

  useEffect(() => {
    let active = true;
    api<{ username: string; role: string; mfaSetupRequired: boolean }>("/api/auth/session")
      .then((session) => {
        if (active) {
          setUser({ username: session.username, role: session.role });
          setMfaSetupRequired(session.mfaSetupRequired);
        }
      })
      .catch(() => undefined)
      .finally(() => {
        if (active) setLoading(false);
      });
    const clearSession = () => {
      if (!userRef.current) return;
      setUser(null);
      setOrganizations([]);
      setMfaSetupRequired(false);
    };
    window.addEventListener("idsf:unauthorized", clearSession);
    return () => {
      active = false;
      window.removeEventListener("idsf:unauthorized", clearSession);
    };
  }, []);

  useEffect(() => {
    if (!user || mfaSetupRequired) {
      setOrganizations([]);
      return;
    }
    let active = true;
    api<Organization[]>("/api/organizations")
      .then((items) => {
        if (!active) return;
        setOrganizations(items);
        const selected = items.some((item) => item.organizationId === activeOrganizationId)
          ? activeOrganizationId
          : items[0]?.organizationId ?? null;
        setActiveOrganization(selected);
        if (selected) setActiveOrganizationId(selected);
        else localStorage.removeItem("idsf_active_organization_id");
        setOrganizationError(null);
      })
      .catch(() => {
        if (active) setOrganizationError("Could not load organization memberships.");
      });
    return () => {
      active = false;
    };
  }, [user, mfaSetupRequired]);

  const value = useMemo<AuthState>(
    () => ({
      user,
      loading,
      organizations,
      activeOrganizationId,
      organizationError,
      mfaSetupRequired,
      login: async (username, password, mfaCode) => {
        const result = await api<{ username: string; role: string; mfaSetupRequired: boolean }>("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ username, password, mfaCode: mfaCode || null }),
        });
        const next = { username: result.username, role: result.role };
        setUser(next);
        setMfaSetupRequired(result.mfaSetupRequired);
      },
      registerOrganization: async (organizationName, username, password) => {
        const result = await api<{
          username: string;
          organizationId: string;
          role: string;
          mfaSetupRequired: boolean;
        }>("/api/organizations/register", {
          method: "POST",
          body: JSON.stringify({ organizationName, username, password }),
        });
        const nextUser = { username: result.username, role: result.role };
        setUser(nextUser);
        setActiveOrganization(result.organizationId);
        setActiveOrganizationId(result.organizationId);
        setMfaSetupRequired(result.mfaSetupRequired);
      },
      beginMfaEnrollment: (password) =>
        api<{ secret: string; provisioningUri: string }>("/api/auth/mfa/enroll", {
          method: "POST",
          body: JSON.stringify({ password }),
        }),
      confirmMfaEnrollment: async (code) => {
        await api<{ mfaEnabled: boolean }>("/api/auth/mfa/confirm", {
          method: "POST",
          body: JSON.stringify({ code }),
        });
        setMfaSetupRequired(false);
      },
      logout: async () => {
        await api<{ status: string }>("/api/auth/logout", { method: "POST" });
        localStorage.removeItem("idsf_active_organization_id");
        setUser(null);
        setOrganizations([]);
        setActiveOrganization(null);
        setMfaSetupRequired(false);
      },
      switchOrganization: (id) => {
        if (!organizations.some((organization) => organization.organizationId === id)) {
          throw new Error("Cannot switch to an organization without membership.");
        }
        setActiveOrganization(id);
        setActiveOrganizationId(id);
      },
    }),
    [user, loading, organizations, activeOrganizationId, organizationError, mfaSetupRequired],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return ctx;
}
