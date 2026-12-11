import React from 'react';
import {
  AppWindow,
  Clapperboard,
  Coffee,
  Gamepad2,
  Globe,
  Hourglass,
  Lock,
  MessageCircle,
  PlusCircle,
  Puzzle,
  Timer,
  Unlock,
} from 'lucide-react';

export function AppIconTile({
  type,
  size = 'md',
}: {
  type: 'math' | 'browser' | 'video' | 'game' | 'chat' | 'other';
  size?: 'sm' | 'md';
}) {
  const dim = size === 'sm' ? 'w-9 h-9 rounded-xl' : 'w-11 h-11 rounded-xl';

  switch (type) {
    case 'math':
      return (
        <div
          className={`${dim} bg-gradient-to-br from-[#10B981] to-[#059669] flex items-center justify-center shrink-0 shadow-[0_3px_10px_-2px_rgba(16,185,129,0.38)]`}
        >
          <svg
            viewBox="0 0 24 24"
            className="w-5 h-5"
            fill="none"
            aria-hidden="true"
          >
            <rect x="4" y="5" width="9" height="12" rx="1.5" fill="#FDE68A" />
            <rect x="8" y="6" width="9" height="12" rx="1.5" fill="#93C5FD" />
            <rect x="11" y="7" width="9" height="12" rx="1.5" fill="#FFFFFF" />
          </svg>
        </div>
      );
    case 'browser':
      return (
        <div
          className={`${dim} bg-gradient-to-br from-[#0EA5E9] to-[#0284C7] text-white flex items-center justify-center shrink-0 shadow-[0_3px_10px_-2px_rgba(2,132,199,0.38)]`}
        >
          <Globe className="w-5 h-5 stroke-[1.9]" />
        </div>
      );
    case 'video':
      return (
        <div
          className={`${dim} bg-gradient-to-br from-[#F59E0B] to-[#D97706] text-white flex items-center justify-center shrink-0 shadow-[0_3px_10px_-2px_rgba(217,119,6,0.38)]`}
        >
          <Clapperboard className="w-5 h-5 stroke-[1.9]" />
        </div>
      );
    case 'game':
      return (
        <div
          className={`${dim} bg-gradient-to-br from-[#6366F1] to-[#4F46E5] text-white flex items-center justify-center shrink-0 shadow-[0_3px_10px_-2px_rgba(79,70,229,0.35)]`}
        >
          <Gamepad2 className="w-5 h-5 stroke-[1.9]" />
        </div>
      );
    case 'chat':
      return (
        <div
          className={`${dim} bg-gradient-to-br from-[#F43F5E] to-[#E11D48] text-white flex items-center justify-center shrink-0 shadow-[0_3px_10px_-2px_rgba(225,29,72,0.35)]`}
        >
          <MessageCircle className="w-5 h-5 stroke-[1.9] fill-white/90" />
        </div>
      );
    case 'other':
      return (
        <div
          className={`${dim} bg-gradient-to-br from-[#64748B] to-[#475569] text-white flex items-center justify-center shrink-0 shadow-[0_3px_10px_-2px_rgba(71,85,105,0.35)]`}
        >
          <AppWindow className="w-5 h-5 stroke-[1.9]" />
        </div>
      );
  }
}

export function RequestIconTile({ type }: { type: 'stopwatch' | 'puzzle' }) {
  if (type === 'stopwatch') {
    return (
      <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-[#F59E0B] to-[#D97706] text-white flex items-center justify-center shrink-0 shadow-[0_3px_10px_-2px_rgba(217,119,6,0.35)]">
        <Timer className="w-5 h-5 stroke-[2.1]" />
      </div>
    );
  }
  return (
    <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-[#6366F1] to-[#4F46E5] text-white flex items-center justify-center shrink-0 shadow-[0_3px_10px_-2px_rgba(79,70,229,0.35)]">
      <Puzzle className="w-5 h-5 stroke-[2]" />
    </div>
  );
}

export function RemoteIconTile({
  type,
}: {
  type:
    | 'break_15'
    | 'pause_today'
    | 'resume_today'
    | 'lock_now'
    | 'unlock'
    | 'add_minutes_15';
}) {
  if (type === 'add_minutes_15') {
    return (
      <div className="w-11 h-11 rounded-xl bg-[#E0F2FE] text-[#0284C7] flex items-center justify-center shrink-0">
        <PlusCircle className="w-5 h-5 stroke-[2]" />
      </div>
    );
  }
  if (type === 'break_15') {
    return (
      <div className="w-11 h-11 rounded-xl bg-[#CCFBF1] text-[#0F766E] flex items-center justify-center shrink-0">
        <Coffee className="w-5 h-5 stroke-[2]" />
      </div>
    );
  }
  if (type === 'pause_today') {
    return (
      <div className="w-11 h-11 rounded-xl bg-[#FEF3C7] text-[#B45309] flex items-center justify-center shrink-0">
        <Hourglass className="w-5 h-5 stroke-[2]" />
      </div>
    );
  }
  if (type === 'resume_today') {
    return (
      <div className="w-11 h-11 rounded-xl bg-[#CCFBF1] text-[#0F766E] flex items-center justify-center shrink-0">
        <Timer className="w-5 h-5 stroke-[2]" />
      </div>
    );
  }
  if (type === 'unlock') {
    return (
      <div className="w-11 h-11 rounded-xl bg-[#D1FAE5] text-[#059669] flex items-center justify-center shrink-0">
        <Unlock className="w-5 h-5 stroke-[2]" />
      </div>
    );
  }
  return (
    <div className="w-11 h-11 rounded-xl bg-[#FFE4E6] text-[#BE123C] flex items-center justify-center shrink-0">
      <Lock className="w-5 h-5 stroke-[2]" />
    </div>
  );
}
