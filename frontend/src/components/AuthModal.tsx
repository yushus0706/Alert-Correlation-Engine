import { useState, type FormEvent } from 'react';
import { Lock, Shield, ShieldCheck, ArrowRight, Eye } from 'lucide-react';
import { api, ApiError } from '../api';
import type { UserProfile, UserRole } from '../types';

interface AuthModalProps {
  onAuthenticated: (user: UserProfile) => void;
  onClose?: () => void;
  isSwitchMode?: boolean;
}

export function AuthModal({ onAuthenticated, onClose, isSwitchMode = false }: AuthModalProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busyRole, setBusyRole] = useState<UserRole | 'form' | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleDemo(role: UserRole) {
    setError(null);
    setBusyRole(role);
    try {
      const profile = await api.demoLogin(role);
      onAuthenticated(profile);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to start demo session.');
    } finally {
      setBusyRole(null);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusyRole('form');
    try {
      const profile = await api.login(username.trim(), password);
      onAuthenticated(profile);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Authentication failed.');
    } finally {
      setBusyRole(null);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ backgroundColor: 'rgba(9, 9, 11, 0.88)', backdropFilter: 'blur(8px)' }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-dialog-title"
    >
      <div
        className="w-full max-w-md rounded-xl border border-line bg-surface p-6"
        style={{ boxShadow: '0 24px 48px rgba(0, 0, 0, 0.5)' }}
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-line-strong bg-elevated text-ink">
              <Shield className="h-4 w-4" strokeWidth={1.8} />
            </div>
            <div>
              <h1 id="auth-dialog-title" className="text-base font-semibold tracking-tight text-ink">
                {isSwitchMode ? 'Switch operator role' : 'C2 Alert Correlation Engine'}
              </h1>
              <p className="text-xs text-muted">
                {isSwitchMode
                  ? 'Select a role to test RBAC permissions across triage and ingestion.'
                  : 'HttpOnly JWT cookie session with CSRF protection and role-gated actions.'}
              </p>
            </div>
          </div>
          {isSwitchMode && onClose && (
            <button
              type="button"
              onClick={onClose}
              className="rounded-md px-2 py-1 text-xs text-muted hover:bg-elevated hover:text-ink"
            >
              Close
            </button>
          )}
        </div>

        <div className="mt-6 space-y-2.5">
          <p className="text-xs font-medium text-muted">One-click demo sessions</p>
          <button
            type="button"
            disabled={busyRole !== null}
            onClick={() => handleDemo('admin')}
            className="flex w-full items-center justify-between rounded-lg border border-line-strong bg-elevated px-3.5 py-3 text-left transition-colors hover:border-ink/40 hover:bg-hover disabled:opacity-50"
          >
            <div className="flex items-center gap-3">
              <ShieldCheck className="h-4 w-4 shrink-0 text-critical" strokeWidth={1.8} />
              <div>
                <div className="text-sm font-medium text-ink">SOC Lead / Admin</div>
                <div className="text-xs text-muted">
                  Triage, live weight re-scoring, STIX export, CSV upload
                </div>
              </div>
            </div>
            <ArrowRight className="h-4 w-4 shrink-0 text-muted" />
          </button>

          <button
            type="button"
            disabled={busyRole !== null}
            onClick={() => handleDemo('analyst')}
            className="flex w-full items-center justify-between rounded-lg border border-line bg-canvas px-3.5 py-3 text-left transition-colors hover:border-line-strong hover:bg-elevated disabled:opacity-50"
          >
            <div className="flex items-center gap-3">
              <Eye className="h-4 w-4 shrink-0 text-emerald" strokeWidth={1.8} />
              <div>
                <div className="text-sm font-medium text-ink">SOC Analyst (read-only)</div>
                <div className="text-xs text-muted">
                  Queue inspection, attack graph, SHAP evidence, benchmarks
                </div>
              </div>
            </div>
            <ArrowRight className="h-4 w-4 shrink-0 text-muted" />
          </button>
        </div>

        <div className="my-5 flex items-center gap-3">
          <div className="h-px flex-1 bg-line" />
          <span className="text-xs text-muted">or sign in with credentials</span>
          <div className="h-px flex-1 bg-line" />
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label htmlFor="soc-username" className="mb-1 block text-xs font-medium text-muted">
              Username
            </label>
            <input
              id="soc-username"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="lead or analyst"
              required
              className="h-9 w-full rounded-md border border-line bg-canvas px-3 text-sm text-ink placeholder:text-muted/60 focus:border-line-strong focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="soc-password" className="mb-1 block text-xs font-medium text-muted">
              Password
            </label>
            <input
              id="soc-password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
              required
              className="h-9 w-full rounded-md border border-line bg-canvas px-3 text-sm text-ink placeholder:text-muted/60 focus:border-line-strong focus:outline-none"
            />
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-md border px-3 py-2 text-xs text-critical"
              style={{
                backgroundColor: 'var(--risk-critical-soft)',
                borderColor: 'var(--risk-critical-border)',
              }}
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={busyRole !== null}
            className="flex h-9 w-full items-center justify-center gap-2 rounded-md bg-ink text-sm font-medium text-canvas transition-opacity hover:opacity-90 disabled:opacity-50"
          >
            <Lock className="h-3.5 w-3.5" />
            {busyRole === 'form' ? 'Verifying session...' : 'Sign in'}
          </button>
        </form>
      </div>
    </div>
  );
}
