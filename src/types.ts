export type AppMode = 'parent' | 'child';

export type ParentTab =
  | 'overview'
  | 'apps'
  | 'webfilter'
  | 'reports'
  | 'requests'
  | 'remote'
  | 'profile';

export type WebPolicy = 'block' | 'limit' | 'allow';

export type AgeTierId = '6-8' | '9-11' | '12-14';

export type AppCategory =
  | 'Học tập'
  | 'Trình duyệt'
  | 'Giải trí'
  | 'Game'
  | 'Khác';

export type WarningLevel = 10 | 5 | 1 | 0;

export type TaskRewardStatus = 'assigned' | 'submitted' | 'approved' | 'rejected';

export interface CategoryBudgetRule {
  category: AppCategory;
  dailyLimitMinutes: number | null;
  usedSecondsToday: number;
  usedMinutesToday: number;
  locked: boolean;
}

export interface TaskRewardItem {
  id: string;
  deviceId: string;
  title: string;
  description: string;
  rewardMinutes: number;
  status: TaskRewardStatus;
  childNote?: string | null;
  createdAt: string;
  completedAt?: string | null;
  approvedAt?: string | null;
}

export function createDefaultScheduleMatrix(defaultAllowed = true): boolean[][] {
  return Array.from({ length: 7 }, () =>
    Array.from({ length: 48 }, () => defaultAllowed)
  );
}

export function isScheduleSlotAllowed(
  matrix?: boolean[][] | null,
  date = new Date()
): boolean {
  if (!matrix || matrix.length !== 7) return true;
  const jsDay = date.getDay(); // 0=Sun..6=Sat
  const dayIdx = jsDay === 0 ? 6 : jsDay - 1; // 0=Mon..6=Sun
  const slotIdx = date.getHours() * 2 + (date.getMinutes() >= 30 ? 1 : 0);
  const row = matrix[dayIdx];
  if (!row || row.length !== 48) return true;
  return Boolean(row[slotIdx]);
}

export interface AppRule {
  id: string;
  name: string;
  verification: string;
  category: AppCategory;
  scheduleText: string;
  enabled: boolean;
  iconType: 'math' | 'browser' | 'video' | 'game' | 'chat' | 'other';
  executableNames?: string[];
  sha256Hashes?: string[];
  executablePaths?: string[];
  blockReason?: string | null;
  blockDurationLabel?: string | null;
  blockUntil?: string | null;
  source?: string;
  runningNow?: boolean;
}

export type WebCategoryId =
  | 'education'
  | 'entertainment'
  | 'social'
  | 'games'
  | 'inappropriate'
  | 'uncategorized';

export interface WebCategoryRule {
  id: string;
  name: string;
  policy: WebPolicy;
  reason?: string | null;
}

export interface ChildRequest {
  id: string;
  type: 'extra_time' | 'open_app';
  title: string;
  reason: string;
  sender: string;
  timestamp: string;
  status: 'pending' | 'approved' | 'rejected';
  minutesDelta?: number;
  iconType: 'stopwatch' | 'puzzle';
}

export interface RemoteCommandNotice {
  id: string;
  type:
    | 'break_15'
    | 'pause_today'
    | 'resume_today'
    | 'lock_now'
    | 'unlock'
    | 'add_minutes_15';
  title: string;
  message: string;
  sentAt: string;
}

export interface WeeklyUsageDay {
  day: string;
  minutes: number;
  overLimit?: boolean;
}

export interface AgeProfileOption {
  id: AgeTierId;
  ageRange: string;
  title: string;
  dailyLimitMinutes: number;
  weekdayLimitMinutes: number;
  weekendLimitMinutes: number;
  bullets: string[];
}

