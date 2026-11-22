import React, { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { ShieldCheck, Cpu } from 'lucide-react';

interface BootLoadingScreenProps {
  onComplete: () => void;
}

const BOOT_LOGS = [
  'Initializing SecureMesh Autonomous Zero-Trust Kernel...',
  'Verifying mTLS SPIFFE X.509 Cryptographic Root Bundle...',
  'Validating SHA-256 Tamper-Evident Ledger Integrity [PASSED]...',
  'Compiling Dynamic Envoy xDS RBAC Ingress Pipeline...',
  'Hydrating 6-Role Multi-Tenant Security Matrix...',
  'Zero-Trust Mesh Control Plane Ready.',
];

export const BootLoadingScreen: React.FC<BootLoadingScreenProps> = ({ onComplete }) => {
  const [progress, setProgress] = useState(12);
  const [currentLogIndex, setCurrentLogIndex] = useState(0);

  useEffect(() => {
    const progressInterval = setInterval(() => {
      setProgress((prev) => {
        if (prev >= 100) {
          clearInterval(progressInterval);
          setTimeout(onComplete, 450);
          return 100;
        }
        const next = prev + Math.floor(Math.random() * 18 + 12);
        return Math.min(next, 100);
      });
    }, 160);

    const logInterval = setInterval(() => {
      setCurrentLogIndex((prev) => {
        if (prev < BOOT_LOGS.length - 1) return prev + 1;
        clearInterval(logInterval);
        return prev;
      });
    }, 240);

    return () => {
      clearInterval(progressInterval);
      clearInterval(logInterval);
    };
  }, [onComplete]);

  return (
    <AnimatePresence>
      <motion.div
        initial={{ opacity: 1 }}
        exit={{ opacity: 0, scale: 0.98, filter: 'blur(10px)' }}
        transition={{ duration: 0.5, ease: [0.16, 1, 0.3, 1] }}
        className="fixed inset-0 z-50 flex flex-col items-center justify-center bg-[#07050E] text-slate-100 select-none overflow-hidden"
      >
        {/* Ambient background glows */}
        <div className="absolute -top-32 -left-32 w-96 h-96 rounded-full bg-violet-600/20 blur-[120px] pointer-events-none" />
        <div className="absolute -bottom-32 -right-32 w-96 h-96 rounded-full bg-cyan-500/20 blur-[120px] pointer-events-none" />

        {/* Center Emblem with Pulsing Particle Ring */}
        <div className="relative mb-8 flex items-center justify-center">
          <motion.div
            animate={{ rotate: 360 }}
            transition={{ duration: 18, repeat: Infinity, ease: 'linear' }}
            className="absolute w-36 h-36 rounded-full border border-dashed border-violet-500/30"
          />
          <motion.div
            animate={{ rotate: -360 }}
            transition={{ duration: 12, repeat: Infinity, ease: 'linear' }}
            className="absolute w-48 h-48 rounded-full border border-dotted border-cyan-500/25"
          />

          {/* Glowing Glass Icon Core */}
          <motion.div
            initial={{ scale: 0.8, opacity: 0 }}
            animate={{ scale: 1, opacity: 1 }}
            transition={{ duration: 0.6, type: 'spring' }}
            className="relative z-10 flex h-24 w-24 items-center justify-center rounded-3xl bg-gradient-to-br from-violet-600/40 via-indigo-900/60 to-black/80 p-5 shadow-2xl backdrop-blur-2xl border border-violet-500/40 shadow-violet-500/30"
          >
            <ShieldCheck className="h-12 w-12 text-violet-400 drop-shadow-[0_0_15px_rgba(139,92,246,0.8)]" />
          </motion.div>
        </div>

        {/* Brand Name & Tagline */}
        <motion.div
          initial={{ y: 15, opacity: 0 }}
          animate={{ y: 0, opacity: 1 }}
          transition={{ delay: 0.15, duration: 0.5 }}
          className="text-center mb-6"
        >
          <div className="flex items-center justify-center gap-2 mb-2">
            <span className="font-heading text-2xl font-extrabold tracking-tight bg-gradient-to-r from-violet-300 via-indigo-100 to-cyan-300 bg-clip-text text-transparent">
              SECUREMESH
            </span>
            <span className="rounded-full bg-violet-500/20 px-2 py-0.5 text-[10px] font-mono font-semibold text-violet-300 border border-violet-500/30">
              v1.0.0-PROD
            </span>
          </div>
          <p className="text-xs text-slate-400 font-mono tracking-wide">
            Next-Gen Autonomous Zero-Trust Service Mesh
          </p>
        </motion.div>

        {/* Sleek Progress Bar */}
        <div className="w-80 max-w-[90vw] mb-4">
          <div className="flex justify-between text-[11px] font-mono text-slate-400 mb-1.5">
            <span className="flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-cyan-400 animate-pulse" />
              ORCHESTRATING RUNTIME
            </span>
            <span className="font-semibold text-cyan-400">{progress}%</span>
          </div>
          <div className="h-1.5 w-full rounded-full bg-slate-900 overflow-hidden border border-violet-500/20">
            <motion.div
              className="h-full rounded-full bg-gradient-to-r from-violet-500 via-indigo-400 to-cyan-400 shadow-[0_0_12px_rgba(56,189,248,0.8)]"
              style={{ width: `${progress}%` }}
              transition={{ ease: 'easeOut' }}
            />
          </div>
        </div>

        {/* Live Terminal Log Line */}
        <div className="h-6 w-96 max-w-[90vw] text-center">
          <AnimatePresence mode="wait">
            <motion.p
              key={currentLogIndex}
              initial={{ opacity: 0, y: 5 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -5 }}
              transition={{ duration: 0.2 }}
              className="text-[11px] font-mono text-slate-400 truncate"
            >
              <span className="text-violet-400">› </span>
              {BOOT_LOGS[currentLogIndex]}
            </motion.p>
          </AnimatePresence>
        </div>
      </motion.div>
    </AnimatePresence>
  );
};
