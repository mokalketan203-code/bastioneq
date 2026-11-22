import React from 'react';
import { motion } from 'framer-motion';

interface AnimatedTextProps {
  text: string;
  className?: string;
  shimmer?: boolean;
  gradient?: boolean;
  delay?: number;
}

export const AnimatedText: React.FC<AnimatedTextProps> = ({
  text,
  className = '',
  shimmer = false,
  gradient = false,
  delay = 0,
}) => {
  const words = text.split(' ');

  const container = {
    hidden: { opacity: 0 },
    visible: (i = 1) => ({
      opacity: 1,
      transition: { staggerChildren: 0.06, delayChildren: 0.04 * i + delay },
    }),
  };

  const child = {
    visible: {
      opacity: 1,
      y: 0,
      filter: 'blur(0px)',
      transition: {
        type: 'spring' as const,
        damping: 18,
        stiffness: 220,
      },
    },
    hidden: {
      opacity: 0,
      y: 14,
      filter: 'blur(4px)',
      transition: {
        type: 'spring' as const,
        damping: 18,
        stiffness: 220,
      },
    },
  };

  return (
    <motion.span
      className={`inline-flex flex-wrap gap-x-1.5 ${shimmer ? 'animate-shimmer' : ''} ${className}`}
      variants={container}
      initial="hidden"
      animate="visible"
    >
      {words.map((word, index) => (
        <motion.span
          key={index}
          variants={child}
          className={`inline-block ${
            gradient
              ? 'bg-gradient-to-r from-violet-400 via-indigo-300 to-cyan-400 bg-clip-text text-transparent'
              : ''
          }`}
        >
          {word}
        </motion.span>
      ))}
    </motion.span>
  );
};
