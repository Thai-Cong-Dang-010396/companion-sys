import React from 'react';
import { Monitor, ShieldCheck, ShieldOff, Users } from 'lucide-react';
import { AppMode, ParentTab } from '../types';

interface TopShellProps {
  mode: AppMode;
  onModeChange: (mode: AppMode) => void;
  activeTab: ParentTab;
  onJumpToFeature: (tab: ParentTab) => void;
  showFeatureMap: boolean;
}

const DEMO_MAP_ITEMS: { id: ParentTab; code: string; label: string }[] = [
  { id: 'profile', code: 'A', label: 'Hồ sơ' },
  { id: 'apps', code: 'B', label: 'App × khung giờ' },
  { id: 'overview', code: 'C', label: 'Thời gian máy' },
  { id: 'webfilter', code: 'D', label: 'Lọc web' },
  { id: 'reports', code: 'E', label: 'Báo cáo' },
  { id: 'requests', code: 'F', label: 'Xin–duyệt' },
  { id: 'remote', code: 'G', label: 'Điều khiển từ xa' },
];

export function TopShell({
  mode,
  onModeChange,
  activeTab,
  onJumpToFeature,
  showFeatureMap,
}: TopShellProps) {
  return (
    <div className="relative z-[45] space-y-3.5">
      {/* Expressive Deep Ocean-to-Teal Brand Header */}
      <header className="relative overflow-hidden rounded-2xl bg-gradient-to-r from-[#102A43] via-[#0F4C5C] to-[#0D6E6E] text-white px-6 py-4.5 shadow-[0_8px_24px_-8px_rgba(15,76,92,0.35)]">
        {/* Subtle decorative geometric light mesh */}
        <div
          className="pointer-events-none absolute -right-12 -top-14 w-64 h-64 rounded-full opacity-20"
          style={{
            background:
              'radial-gradient(circle, #5EEAD4 0%, transparent 70%)',
          }}
          aria-hidden="true"
        />
        <div
          className="pointer-events-none absolute left-1/3 -bottom-20 w-72 h-44 rounded-full opacity-15"
          style={{
            background:
              'radial-gradient(circle, #FBBF24 0%, transparent 70%)',
          }}
          aria-hidden="true"
        />

        <div className="relative flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="flex items-center gap-3.5 min-w-0">
            {/* Warm Amber Companion Emblem */}
            <div
              className="w-11 h-11 rounded-2xl shrink-0 flex items-center justify-center shadow-[0_4px_14px_rgba(245,158,11,0.4)] border border-amber-200/40"
              style={{
                background:
                  'linear-gradient(135deg, #FEF3C7 0%, #FBBF24 45%, #EA580C 100%)',
              }}
              aria-hidden="true"
            >
              <div className="w-4 h-4 rounded-full bg-white/90 shadow-inner" />
            </div>

            <div className="min-w-0">
              <h1 className="font-display text-lg sm:text-xl font-bold tracking-tight text-white leading-tight truncate">
                Người Bạn Đồng Hành
              </h1>
              <p className="text-xs sm:text-[13px] text-[#C8E6E9] truncate mt-0.5">
                Kiểm soát máy tính cho trẻ — minh bạch &amp; đồng thuận
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            {/* Transparency indicator */}
            <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-white/10 backdrop-blur-xs border border-white/15 text-xs font-medium text-[#E0F7F4] whitespace-nowrap">
              <ShieldCheck className="w-3.5 h-3.5 text-[#5EEAD4]" aria-hidden="true" />
              <span>Đang chạy công khai</span>
            </div>

            {/* Mode Switcher */}
            <div
              className="inline-flex items-center p-1 rounded-xl bg-[#0A2233]/65 border border-white/15"
              role="tablist"
              aria-label="Chuyển chế độ xem"
            >
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'parent'}
                onClick={() => onModeChange('parent')}
                className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs sm:text-[13px] font-semibold transition-all whitespace-nowrap cursor-pointer ${
                  mode === 'parent'
                    ? 'bg-white text-[#102A43] shadow-sm'
                    : 'text-[#CFE8EC] hover:text-white'
                }`}
              >
                <Users className="w-3.5 h-3.5" aria-hidden="true" />
                <span>App Phụ huynh</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'child'}
                onClick={() => onModeChange('child')}
                className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs sm:text-[13px] font-semibold transition-all whitespace-nowrap cursor-pointer ${
                  mode === 'child'
                    ? 'bg-[#FEF3C7] text-[#78350F] shadow-sm'
                    : 'text-[#CFE8EC] hover:text-white'
                }`}
              >
                <Monitor className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Máy của Trẻ (Agent)</span>
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* Feature Map Bar + Privacy Guarantee Strip (only shown in Parent authenticated / mock mode) */}
      {showFeatureMap && (
        <div className="bg-white rounded-2xl border border-[#DFEAEE] px-5 py-3.5 shadow-[0_2px_8px_rgba(16,42,67,0.03)] flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[12.5px] font-semibold text-[#52657A] mr-1.5 whitespace-nowrap">
              Bản đồ chức năng:
            </span>
            {DEMO_MAP_ITEMS.map((item) => {
              const isSelected = mode === 'parent' && activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onJumpToFeature(item.id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[12.5px] font-medium border transition-all whitespace-nowrap cursor-pointer ${
                    isSelected
                      ? 'bg-[#E6F7F4] border-[#5EEAD4] text-[#0F766E] shadow-2xs'
                      : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#334155] hover:bg-[#F0F9F8] hover:border-[#99F6E4] hover:text-[#0F766E]'
                  }`}
                >
                  <span
                    className={`w-4 h-4 rounded text-[10.5px] font-bold flex items-center justify-center ${
                      isSelected
                        ? 'bg-[#0F766E] text-white'
                        : 'bg-[#E2E8F0] text-[#475569]'
                    }`}
                  >
                    {item.code}
                  </span>
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>

          <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-[#FFF1F2] border border-[#FECDD3] text-[#BE123C] text-[12px] font-semibold self-start xl:self-auto shrink-0">
            <ShieldOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Không chụp màn hình / không giám sát lén</span>
          </div>
        </div>
      )}
    </div>
  );
}
