import React, { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  ShieldCheck, Globe, Sun, Moon, LogOut,
  ChevronDown, CheckCircle2, UserCog, Menu, X, Sparkles
} from 'lucide-react';
import { ThemeColors, ROLES_METADATA } from '../theme';
import { User, Organization, Environment } from '../types';

interface NavigationProps {
  colors: ThemeColors;
  theme: 'dark' | 'light';
  setTheme: (t: 'dark' | 'light') => void;
  currentUser: User | null;
  currentOrg: Organization | null;
  currentRole: string;
  onSwitchRole: (role: string) => void;
  currentEnv: Environment | null;
  environments: Environment[];
  onSelectEnv: (env: Environment) => void;
  onLogout: () => void;
  healthStatus: string;
}

export const Navigation: React.FC<NavigationProps> = ({
  colors,
  theme,
  setTheme,
  currentUser,
  currentOrg,
  currentRole,
  onSwitchRole,
  currentEnv,
  environments,
  onSelectEnv,
  onLogout,
  healthStatus,
}) => {
  const [isRoleDropdownOpen, setIsRoleDropdownOpen] = useState(false);
  const [isEnvDropdownOpen, setIsEnvDropdownOpen] = useState(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  const activeRoleMeta = ROLES_METADATA[currentRole] || {
    label: currentRole,
    suite: 'governance',
    summary: 'Custom security persona',
    capabilities: [],
  };

  return (
    <header className="sticky top-0 z-40 w-full px-4 sm:px-8 py-3.5 transition-all duration-300">
      <div
        className="max-w-7xl mx-auto rounded-2xl px-5 py-3 flex items-center justify-between shadow-2xl glass-panel transition-all"
        style={{
          backgroundColor: colors.glassBg,
          border: `1px solid ${colors.glassBorder}`,
          boxShadow: colors.shadow,
        }}
      >
        {/* Brand Logo & System Status */}
        <div className="flex items-center gap-4">
          <motion.div
            whileHover={{ rotate: 10, scale: 1.05 }}
            className="flex items-center gap-3 cursor-pointer"
          >
            <div className="relative flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-violet-600 via-indigo-700 to-cyan-500 p-2 shadow-lg shadow-violet-500/25">
              <ShieldCheck className="h-6 w-6 text-white drop-shadow" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-heading text-lg font-extrabold tracking-tight" style={{ color: colors.mainText }}>
                  SECUREMESH
                </span>
                <span className="hidden sm:inline-flex rounded-full bg-violet-500/15 px-2 py-0.5 text-[10px] font-mono font-bold text-violet-400 border border-violet-500/30">
                  ENTERPRISE
                </span>
              </div>
              <p className="text-[11px] font-mono hidden md:block" style={{ color: colors.secondaryText }}>
                Autonomous Zero-Trust Service Mesh
              </p>
            </div>
          </motion.div>

          {/* Live System Health Beacon */}
          <div className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-full border border-emerald-500/20 bg-emerald-500/10 text-emerald-400 text-xs font-mono">
            <span className="h-2 w-2 rounded-full bg-emerald-400 beacon-pulse" />
            <span>{healthStatus} · 38ms</span>
          </div>
        </div>

        {/* Desktop Controls (Role Switcher, Environment Selector, Theme, Profile) */}
        <div className="hidden md:flex items-center gap-3">
          {/* Trust Domain / Environment Selector */}
          {currentUser && environments.length > 0 && (
            <div className="relative">
              <button
                type="button"
                onClick={() => setIsEnvDropdownOpen(!isEnvDropdownOpen)}
                className="flex items-center gap-2 px-3 py-1.5 rounded-xl text-xs font-mono transition-all border"
                style={{
                  backgroundColor: colors.mainBg,
                  borderColor: colors.border,
                  color: colors.mainText,
                }}
              >
                <Globe className="w-3.5 h-3.5 text-cyan-400" />
                <span className="font-semibold">{currentEnv?.name || 'Environment'}</span>
                <ChevronDown className="w-3 h-3 opacity-60" />
              </button>

              <AnimatePresence>
                {isEnvDropdownOpen && (
                  <motion.div
                    initial={{ opacity: 0, y: 8, scale: 0.95 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={{ opacity: 0, y: 8, scale: 0.95 }}
                    transition={{ duration: 0.15 }}
                    className="absolute right-0 mt-2 w-64 rounded-2xl p-2 shadow-2xl glass-dropdown z-50 border"
                    style={{
                      backgroundColor: theme === 'dark' ? '#0F0B1E' : '#FFFFFF',
                      borderColor: colors.border,
                    }}
                  >
                    <div className="px-3 py-2 text-[10px] font-mono uppercase tracking-wider text-slate-400 border-b border-slate-700/30 mb-1">
                      Active Trust Domains
                    </div>
                    {environments.map((env) => (
                      <button
                        key={env.id}
                        type="button"
                        onClick={() => {
                          onSelectEnv(env);
                          setIsEnvDropdownOpen(false);
                        }}
                        className="w-full text-left px-3 py-2 rounded-xl text-xs transition-all flex items-center justify-between"
                        style={{
                          backgroundColor: currentEnv?.id === env.id ? colors.badgeBg : 'transparent',
                          color: colors.mainText,
                        }}
                      >
                        <div>
                          <div className="font-bold">{env.name}</div>
                          <div className="text-[10px] font-mono text-slate-400">{env.trust_domain}</div>
                        </div>
                        {currentEnv?.id === env.id && <CheckCircle2 className="w-4 h-4 text-emerald-400" />}
                      </button>
                    ))}
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          )}

          {/* 6-Role Switcher Dropdown */}
          {currentUser && (
            <div className="relative">
              <button
                type="button"
                onClick={() => setIsRoleDropdownOpen(!isRoleDropdownOpen)}
                className="flex items-center gap-2 px-3 py-1.5 rounded-xl text-xs font-mono transition-all border shadow-sm"
                style={{
                  backgroundColor: colors.badgeBg,
                  borderColor: colors.primaryAccent,
                  color: colors.primaryAccent,
                }}
              >
                <UserCog className="w-3.5 h-3.5 text-violet-400" />
                <span className="font-bold tracking-wide">{activeRoleMeta.label}</span>
                <span className="px-1.5 py-0.2 rounded-full text-[9px] font-semibold bg-violet-500/20 text-violet-300">
                  {activeRoleMeta.suite === 'governance' ? 'SUITE 1' : 'SUITE 2'}
                </span>
                <ChevronDown className="w-3 h-3 opacity-70" />
              </button>

              <AnimatePresence>
                {isRoleDropdownOpen && (
                  <motion.div
                    initial={{ opacity: 0, y: 8, scale: 0.95 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={{ opacity: 0, y: 8, scale: 0.95 }}
                    transition={{ duration: 0.15 }}
                    className="absolute right-0 mt-2 w-80 rounded-2xl p-2.5 shadow-2xl glass-dropdown z-50 border"
                    style={{
                      backgroundColor: theme === 'dark' ? '#0F0B1E' : '#FFFFFF',
                      borderColor: colors.border,
                    }}
                  >
                    <div className="px-3 py-2 text-[10px] font-mono uppercase tracking-wider text-slate-400 border-b border-slate-700/30 mb-1 flex items-center justify-between">
                      <span>Simulate Role Persona</span>
                      <Sparkles className="w-3 h-3 text-violet-400" />
                    </div>
                    <div className="space-y-1">
                      {Object.entries(ROLES_METADATA).map(([roleKey, meta]) => {
                        const isSelected = currentRole === roleKey;
                        return (
                          <button
                            key={roleKey}
                            type="button"
                            onClick={() => {
                              onSwitchRole(roleKey);
                              setIsRoleDropdownOpen(false);
                            }}
                            className="w-full text-left p-2.5 rounded-xl text-xs transition-all flex flex-col gap-1 border"
                            style={{
                              backgroundColor: isSelected ? colors.badgeBg : 'transparent',
                              borderColor: isSelected ? colors.primaryAccent : 'transparent',
                            }}
                          >
                            <div className="flex items-center justify-between w-full">
                              <span className="font-bold" style={{ color: colors.mainText }}>
                                {meta.label}
                              </span>
                              <span
                                className="text-[9px] font-mono px-2 py-0.5 rounded-full"
                                style={{
                                  backgroundColor: meta.suite === 'governance' ? 'rgba(139,92,246,0.15)' : 'rgba(56,189,248,0.15)',
                                  color: meta.suite === 'governance' ? '#C4B5FD' : '#38BDF8',
                                }}
                              >
                                {meta.suite === 'governance' ? 'Governance' : 'Platform'}
                              </span>
                            </div>
                            <p className="text-[11px] leading-tight text-slate-400">{meta.summary}</p>
                          </button>
                        );
                      })}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          )}

          {/* Theme Toggle Button */}
          <motion.button
            whileTap={{ scale: 0.9 }}
            type="button"
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            className="p-2 rounded-xl transition-all border"
            style={{
              backgroundColor: colors.mainBg,
              borderColor: colors.border,
              color: colors.mainText,
            }}
            title={theme === 'dark' ? 'Switch to Light Theme' : 'Switch to Dark Theme'}
          >
            {theme === 'dark' ? (
              <Sun className="w-4 h-4 text-amber-400" />
            ) : (
              <Moon className="w-4 h-4 text-violet-600" />
            )}
          </motion.button>

          {/* User Profile & Logout */}
          {currentUser && (
            <div className="flex items-center gap-2 pl-2 border-l" style={{ borderColor: colors.border }}>
              <div className="flex items-center gap-2.5">
                <div className="h-8 w-8 rounded-full bg-gradient-to-tr from-violet-600 to-indigo-500 text-white font-bold text-xs flex items-center justify-center shadow-md">
                  {currentUser.full_name?.charAt(0) || currentUser.email.charAt(0).toUpperCase()}
                </div>
                <div className="text-left hidden xl:block">
                  <div className="text-xs font-bold leading-tight" style={{ color: colors.mainText }}>
                    {currentUser.full_name || currentUser.email}
                  </div>
                  <div className="text-[10px] font-mono text-slate-400 leading-tight">
                    {currentOrg?.name || 'Organization'}
                  </div>
                </div>
              </div>

              <motion.button
                whileHover={{ scale: 1.05 }}
                whileTap={{ scale: 0.95 }}
                type="button"
                onClick={onLogout}
                className="p-1.5 rounded-xl text-rose-400 hover:bg-rose-500/10 transition-colors"
                title="Sign Out"
              >
                <LogOut className="w-4 h-4" />
              </motion.button>
            </div>
          )}
        </div>

        {/* Mobile Hamburger Button */}
        <div className="md:hidden flex items-center gap-2">
          <button
            type="button"
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            className="p-2 rounded-xl border"
            style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}
          >
            {theme === 'dark' ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-violet-600" />}
          </button>
          {currentUser && (
            <button
              type="button"
              onClick={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
              className="p-2 rounded-xl border text-violet-400"
              style={{ backgroundColor: colors.mainBg, borderColor: colors.border }}
            >
              {isMobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          )}
        </div>
      </div>

      {/* Mobile Glass Slide-Over Menu */}
      <AnimatePresence>
        {isMobileMenuOpen && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            className="md:hidden mt-3 max-w-7xl mx-auto rounded-2xl p-4 glass-panel border overflow-hidden shadow-2xl"
            style={{
              backgroundColor: theme === 'dark' ? '#0F0B1E' : '#FFFFFF',
              borderColor: colors.glassBorder,
            }}
          >
            <div className="space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-slate-700/20">
                <div>
                  <div className="font-bold text-sm" style={{ color: colors.mainText }}>
                    {currentUser?.full_name || currentUser?.email}
                  </div>
                  <div className="text-xs text-slate-400">{currentOrg?.name}</div>
                </div>
                <button
                  type="button"
                  onClick={onLogout}
                  className="px-3 py-1.5 rounded-xl bg-rose-500/10 text-rose-400 text-xs font-semibold flex items-center gap-1.5"
                >
                  <LogOut className="w-3.5 h-3.5" /> Sign Out
                </button>
              </div>

              <div>
                <label className="text-[11px] font-mono text-slate-400 uppercase tracking-wider block mb-1.5">
                  Select Role Persona
                </label>
                <div className="grid grid-cols-2 gap-2">
                  {Object.entries(ROLES_METADATA).map(([rk, meta]) => (
                    <button
                      key={rk}
                      type="button"
                      onClick={() => {
                        onSwitchRole(rk);
                        setIsMobileMenuOpen(false);
                      }}
                      className="p-2 rounded-xl text-left border text-xs"
                      style={{
                        backgroundColor: currentRole === rk ? colors.badgeBg : 'transparent',
                        borderColor: currentRole === rk ? colors.primaryAccent : colors.border,
                        color: colors.mainText,
                      }}
                    >
                      <div className="font-bold">{meta.label}</div>
                      <div className="text-[10px] text-slate-400">{meta.suite}</div>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
};
