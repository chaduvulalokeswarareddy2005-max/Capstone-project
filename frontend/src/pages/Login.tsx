import { useState, type FormEvent, type ReactNode } from "react";
import { Navigate } from "react-router-dom";
import { DEMO_MODE } from "../api/client";
import { Icon } from "../components/ui";
import { useAuth } from "../auth/AuthContext";

export function LoginPage() {
  const {
    user,
    login,
    registerOrganization,
    mfaSetupRequired,
    beginMfaEnrollment,
    confirmMfaEnrollment,
  } = useAuth();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [organizationName, setOrganizationName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [setupPassword, setSetupPassword] = useState("");
  const [setupCode, setSetupCode] = useState("");
  const [provisioningUri, setProvisioningUri] = useState("");
  const [mfaSecret, setMfaSecret] = useState("");
  const [error, setError] = useState("");

  if (user && mfaSetupRequired) {
    async function startEnrollment() {
      setError("");
      try {
        const enrollment = await beginMfaEnrollment(setupPassword);
        setMfaSecret(enrollment.secret);
        setProvisioningUri(enrollment.provisioningUri);
      } catch {
        setError("Could not start MFA enrollment. Confirm your password and try again.");
      }
    }

    async function confirmEnrollment(event: FormEvent) {
      event.preventDefault();
      setError("");
      try {
        await confirmMfaEnrollment(setupCode);
      } catch {
        setError("Authenticator code is invalid or expired.");
      }
    }

    return (
      <AuthShell><form className="login" onSubmit={confirmEnrollment}>
        <h1>Set up required MFA</h1>
        <p>Owners and admins must enable an authenticator app before continuing.</p>
        {!mfaSecret ? (
          <>
            <label htmlFor="setup-password">Confirm your password</label>
            <input
              id="setup-password"
              type="password"
              autoComplete="current-password"
              value={setupPassword}
              onChange={(event) => setSetupPassword(event.target.value)}
              required
            />
            <button type="button" onClick={() => void startEnrollment()}>Generate authenticator setup</button>
          </>
        ) : (
          <>
            <label htmlFor="totp-secret">Manual setup key</label>
            <code id="totp-secret">{mfaSecret}</code>
            <label htmlFor="totp-uri">Authenticator link</label>
            <a id="totp-uri" href={provisioningUri} className="mono" style={{ wordBreak: "break-all" }}>Open in authenticator app</a>
            <label htmlFor="setup-code">Authenticator code</label>
            <input
              id="setup-code"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              value={setupCode}
              onChange={(event) => setSetupCode(event.target.value)}
              required
            />
            <button type="submit">Enable MFA</button>
          </>
        )}
        {error ? <p className="error" role="alert">{error}</p> : null}
      </form></AuthShell>
    );
  }

  if (user) {
    return <Navigate to="/overview" replace />;
  }

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setError("");
    try {
      if (mode === "register") {
        await registerOrganization(organizationName, username, password);
      } else {
        await login(username, password, mfaCode);
      }
    } catch (reason) {
      setError(reason instanceof Error && reason.message && !reason.message.startsWith("Request failed") ? reason.message : mode === "register" ? "Organization registration failed." : "Sign-in failed. Check your details and try again.");
    }
  }

  return (
    <AuthShell><form className="login" onSubmit={onSubmit}>
      <h1>{mode === "register" ? "Create an organization" : "Sign in to IDSF"}</h1>
      <p>{mode === "register" ? "Set up your workspace in a minute." : "Welcome back. Sign in to continue."}</p>
      {mode === "register" ? (
        <>
          <label htmlFor="organization">Organization name</label>
          <input
            id="organization"
            value={organizationName}
            onChange={(event) => setOrganizationName(event.target.value)}
            required
          />
        </>
      ) : null}
      <label htmlFor="username">Username</label>
      <input id="username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
      <label htmlFor="password">Password</label>
      <input
        id="password"
        type="password"
        autoComplete={mode === "register" ? "new-password" : "current-password"}
        minLength={mode === "register" ? 14 : undefined}
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        required
      />
      {mode === "login" ? (
        <>
          <label htmlFor="mfa-code">Authenticator code (owners/admins)</label>
          <input
            id="mfa-code"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            value={mfaCode}
            onChange={(event) => setMfaCode(event.target.value)}
          />
        </>
      ) : null}
      {error ? <p className="error" role="alert" style={{ marginTop: 12 }}>{error}</p> : null}
      <button type="submit">{mode === "register" ? "Create organization" : "Continue"}</button>
      <div className="switch">
        <button type="button" onClick={() => setMode(mode === "login" ? "register" : "login")}>
          {mode === "login" ? "Register an organization" : "Back to sign in"}
        </button>
      </div>
      {DEMO_MODE ? <p className="faint" style={{ marginTop: 14, textAlign: "center" }}>Demo mode: enter any username and password.</p> : null}
    </form></AuthShell>
  );
}

function AuthShell({ children }: { children: ReactNode }) {
  return (
    <div className="auth">
      <section className="auth-hero">
        <div className="brand">
          <div className="brand-mark"><Icon name="shield" size={20} /></div>
          <div><b>IDSF</b><small>Intelligent Database Security Framework</small></div>
        </div>
        <div>
          <h1>See risky database activity <span>before it becomes an incident.</span></h1>
          <p className="lead">Monitor PostgreSQL activity, detect suspicious behavior, score the risk and get a clear recommended response.</p>
        </div>
        <div className="flow"><span>Monitor</span><span>Detect</span><span>Assess</span><span>Prioritize</span><span>Recommend</span><span>Audit</span></div>
      </section>
      <section className="auth-form">{children}</section>
    </div>
  );
}
