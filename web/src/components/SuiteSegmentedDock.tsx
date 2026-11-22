import React from 'react';
import { motion } from 'framer-motion';
import {
  ShieldAlert, GitPullRequest, FileCheck2,
  Users, Globe, Cpu, HeartPulse
} from 'lucide-react';
import { ThemeColors } from '../theme';

interface SuiteSegmentedDockProps {
  colors: ThemeColors;
  activeSuite: 'governance' | 'platform';
  onSelectSuite: (suite: 'governance' | 'platform') => void;
  govScreen: 'telemetry' | 'policies' | 'audit';
  onSelectGovScreen: (screen: 'telemetry' | 'policies' | 'audit') => void;
  platformScreen: 'org' | 'environments' | 'workloads' | 'health';
  onSelectPlatformScreen: (screen: 'org' | 'environments' | 'workloads' | 'health') => void;
  telemetryCount?: number;
  draftPoliciesCount?: number;
}

export const SuiteSegmentedDock: React.FC<SuiteSegmentedDockProps> = ({
  colors,
  activeSuite,
  onSelectSuite,
  govScreen,
  onSelectGovScreen,
  platformScreen,
  onSelectPlatformScreen,
  telemetryCount = 0,
  draftPoliciesCount = 0,
}) => {
  return (
    <div className="w-full max-w-7xl mx-auto px-4 sm:px-8 mb-6">
      <div className="flex flex-col md:flex-row items-center justify-between gap-4">
        {/* Main 2-Suite Segmented Switcher */}
        <div
          className="relative flex items-center p-1.5 rounded-2xl glass-panel shadow-xl border w-full md:w-auto"
          style={{
            backgroundColor: colors.glassBg,
            borderColor: colors.glassBorder,
          }}
        >
          {/* Suite 1 Button */}
          <button
            type="button"
            onClick={() => onSelectSuite('governance')}
            className="relative z-10 flex-1 md:flex-initial flex items-center justify-center gap-2.5 px-5 py-2.5 rounded-xl text-xs sm:text-sm font-bold transition-colors"
            style={{
              color: activeSuite === 'governance' ? '#FFFFFF' : colors.secondaryText,
            }}
          >
            <ShieldAlert className="w-4 h-4 text-violet-400" />
            <span>Governance & Security</span>
            <span className="hidden sm:inline-block text-[10px] font-mono px-1.5 py-0.5 rounded-full bg-violet-500/20 text-violet-300">
              Suite 1
            </span>
          </button>

          {/* Suite 2 Button */}
          <button
            type="button"
            onClick={() => onSelectSuite('platform')}
            className="relative z-10 flex-1 md:flex-initial flex items-center justify-center gap-2.5 px-5 py-2.5 rounded-xl text-xs sm:text-sm font-bold transition-colors"
            style={{
              color: activeSuite === 'platform' ? '#FFFFFF' : colors.secondaryText,
            }}
          >
            <Cpu className="w-4 h-4 text-cyan-400" />
            <span>Platform Console</span>
            <span className="hidden sm:inline-block text-[10px] font-mono px-1.5 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300">
              Suite 2
            </span>
          </button>

          {/* Sliding Motion Pill Background */}
          <motion.div
            layoutId="suite-active-pill"
            transition={{ type: 'spring', damping: 24, stiffness: 280 }}
            className="absolute inset-y-1.5 rounded-xl bg-gradient-to-r from-violet-600 via-indigo-600 to-cyan-600 shadow-lg shadow-violet-500/30"
            style={{
              left: activeSuite === 'governance' ? '6px' : '50%',
              width: 'calc(50% - 6px)',
            }}
          />
        </div>

        {/* Sub-view Navigation Tabs */}
        <div
          className="flex items-center gap-1.5 p-1 rounded-2xl glass-panel border overflow-x-auto max-w-full"
          style={{
            backgroundColor: colors.glassBg,
            borderColor: colors.border,
          }}
        >
          {activeSuite === 'governance' ? (
            <>
              <button
                type="button"
                onClick={() => onSelectGovScreen('telemetry')}
                className="relative px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 transition-all whitespace-nowrap"
                style={{
                  color: govScreen === 'telemetry' ? '#FFFFFF' : colors.secondaryText,
                  backgroundColor: govScreen === 'telemetry' ? colors.primaryAccent : 'transparent',
                }}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Threat Telemetry</span>
                {telemetryCount > 0 && (
                  <span className="text-[10px] px-1.5 rounded-full bg-white/20 font-mono">
                    {telemetryCount}
                  </span>
                )}
              </button>

              <button
                type="button"
                onClick={() => onSelectGovScreen('policies')}
                className="relative px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 transition-all whitespace-nowrap"
                style={{
                  color: govScreen === 'policies' ? '#FFFFFF' : colors.secondaryText,
                  backgroundColor: govScreen === 'policies' ? colors.primaryAccent : 'transparent',
                }}
              >
                <GitPullRequest className="w-3.5 h-3.5" />
                <span>Policy Governance</span>
                {draftPoliciesCount > 0 && (
                  <span className="text-[10px] px-1.5 rounded-full bg-amber-400/30 text-amber-200 font-mono">
                    {draftPoliciesCount}
                  </span>
                )}
              </button>

              <button
                type="button"
                onClick={() => onSelectGovScreen('audit')}
                className="relative px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 transition-all whitespace-nowrap"
                style={{
                  color: govScreen === 'audit' ? '#FFFFFF' : colors.secondaryText,
                  backgroundColor: govScreen === 'audit' ? colors.primaryAccent : 'transparent',
                }}
              >
                <FileCheck2 className="w-3.5 h-3.5" />
                <span>Audit Vault</span>
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={() => onSelectPlatformScreen('org')}
                className="relative px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 transition-all whitespace-nowrap"
                style={{
                  color: platformScreen === 'org' ? '#FFFFFF' : colors.secondaryText,
                  backgroundColor: platformScreen === 'org' ? colors.primaryAccent : 'transparent',
                }}
              >
                <Users className="w-3.5 h-3.5" />
                <span>Team & Roster</span>
              </button>

              <button
                type="button"
                onClick={() => onSelectPlatformScreen('environments')}
                className="relative px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 transition-all whitespace-nowrap"
                style={{
                  color: platformScreen === 'environments' ? '#FFFFFF' : colors.secondaryText,
                  backgroundColor: platformScreen === 'environments' ? colors.primaryAccent : 'transparent',
                }}
              >
                <Globe className="w-3.5 h-3.5" />
                <span>Trust Domains</span>
              </button>

              <button
                type="button"
                onClick={() => onSelectPlatformScreen('workloads')}
                className="relative px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 transition-all whitespace-nowrap"
                style={{
                  color: platformScreen === 'workloads' ? '#FFFFFF' : colors.secondaryText,
                  backgroundColor: platformScreen === 'workloads' ? colors.primaryAccent : 'transparent',
                }}
              >
                <Cpu className="w-3.5 h-3.5" />
                <span>SPIFFE Workloads</span>
              </button>

              <button
                type="button"
                onClick={() => onSelectPlatformScreen('health')}
                className="relative px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 transition-all whitespace-nowrap"
                style={{
                  color: platformScreen === 'health' ? '#FFFFFF' : colors.secondaryText,
                  backgroundColor: platformScreen === 'health' ? colors.primaryAccent : 'transparent',
                }}
              >
                <HeartPulse className="w-3.5 h-3.5" />
                <span>Health Probes</span>
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
