import React, { useState } from 'react';
import { ShieldCheck, Eye, EyeOff, AlertCircle, Loader2 } from 'lucide-react';
import { api } from '../api';

interface LoginPageProps {
  onLoginSuccess: () => void;
}

export default function LoginPage({ onLoginSuccess }: LoginPageProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!email.trim() || !password.trim()) {
      setError('Email and password are required.');
      return;
    }
    if (mode === 'register') {
      if (!fullName.trim()) {
        setError('Full name is required.');
        return;
      }
      if (password.length < 8) {
        setError('Password must be at least 8 characters.');
        return;
      }
    }
    setLoading(true);
    try {
      if (mode === 'register') {
        await api.register({
          email: email.trim(),
          password,
          full_name: fullName.trim(),
          organization_name: orgName.trim() || undefined,
        });
      } else {
        await api.login({ email: email.trim(), password });
      }
      onLoginSuccess();
    } catch (err: any) {
      setError(err.message || (mode === 'register' ? 'Registration failed.' : 'Invalid email or password.'));
    } finally {
      setLoading(false);
    }
  };

  const fillDemo = () => {
    if (!import.meta.env.DEV) return;
    setEmail('admin@acme.com');
    setPassword('admin123');
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#0F1117] px-4">
      <div className="w-full max-w-sm">
        {/* Logo */}
        <div className="flex flex-col items-center mb-8">
          <div className="w-11 h-11 rounded-xl bg-indigo-600 flex items-center justify-center mb-4 shadow-lg shadow-indigo-900/40">
            <ShieldCheck size={22} className="text-white" />
          </div>
          <h1 className="text-xl font-semibold text-white">
            {mode === 'login' ? 'Sign in to BastionEQ' : 'Create your BastionEQ account'}
          </h1>
          <p className="text-sm text-slate-500 mt-1">Zero-Trust Control Plane</p>
        </div>

        {/* Card */}
        <div className="card p-6 shadow-2xl shadow-black/40">
          {/* Mode Tabs */}
          <div className="grid grid-cols-2 gap-1 p-1 rounded-lg bg-[#0B0D12] border border-slate-700/50 mb-5">
            <button
              type="button"
              onClick={() => { setMode('login'); setError(''); }}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                mode === 'login' ? 'bg-indigo-600 text-white shadow' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              onClick={() => { setMode('register'); setError(''); }}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                mode === 'register' ? 'bg-indigo-600 text-white shadow' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Create account
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {/* Error */}
            {error && (
              <div className="flex items-start gap-2.5 p-3 rounded-md bg-red-500/10 border border-red-500/25 text-red-400 text-sm">
                <AlertCircle size={15} className="mt-0.5 flex-shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {mode === 'register' && (
              <>
                <div>
                  <label className="label">Full name</label>
                  <input
                    type="text"
                    className="input"
                    placeholder="Alex Morgan"
                    value={fullName}
                    onChange={e => setFullName(e.target.value)}
                    autoComplete="name"
                    disabled={loading}
                  />
                </div>
                <div>
                  <label className="label">Organization name (optional)</label>
                  <input
                    type="text"
                    className="input"
                    placeholder="Acme Security Inc"
                    value={orgName}
                    onChange={e => setOrgName(e.target.value)}
                    autoComplete="organization"
                    disabled={loading}
                  />
                </div>
              </>
            )}

            {/* Email */}
            <div>
              <label className="label">Email address</label>
              <input
                type="email"
                className="input"
                placeholder="you@company.com"
                value={email}
                onChange={e => setEmail(e.target.value)}
                autoComplete="email"
                autoFocus
                disabled={loading}
              />
            </div>

            {/* Password */}
            <div>
              <label className="label">Password</label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  className="input pr-10"
                  placeholder={mode === 'register' ? 'Minimum 8 characters' : '••••••••'}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                  disabled={loading}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(v => !v)}
                  className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-500 hover:text-slate-300 transition-colors"
                  tabIndex={-1}
                >
                  {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>

            {/* Submit */}
            <button
              type="submit"
              disabled={loading}
              className="w-full btn-primary justify-center py-2.5 text-sm font-medium mt-2"
            >
              {loading ? (
                <><Loader2 size={15} className="animate-spin" /> {mode === 'register' ? 'Creating account…' : 'Signing in…'}</>
              ) : (
                mode === 'register' ? 'Create account & launch workspace' : 'Sign in'
              )}
            </button>
          </form>

          {/* Demo auto-fill (stripped from production builds) */}
          {import.meta.env.DEV && mode === 'login' && (
            <div className="mt-4 pt-4 border-t border-slate-700">
              <p className="text-xs text-slate-600 text-center mb-2">Development access</p>
              <button
                type="button"
                onClick={fillDemo}
                className="w-full text-xs py-2 px-3 rounded-md bg-slate-800 border border-slate-600 text-slate-400 hover:text-slate-200 hover:border-slate-500 transition-colors"
              >
                Fill admin credentials
              </button>
            </div>
          )}
        </div>

        <p className="text-center text-xs text-slate-700 mt-6">
          BastionEQ Control Plane · Zero-Trust Service Mesh
        </p>
      </div>
    </div>
  );
}
