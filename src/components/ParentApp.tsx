import React, { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Award,
  BarChart3,
  Calendar,
  Check,
  CheckCircle2,
  Clock,
  Eye,
  FileText,
  Fingerprint,
  Gamepad2,
  Globe,
  Hand,
  Home,
  Info,
  Laptop,
  Loader2,
  Lock,
  LogOut,
  PauseCircle,
  Pencil,
  PhoneCall,
  Plus,
  PlusCircle,
  Puzzle,
  Radio,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Unlock,
  UserCheck,
  X,
} from 'lucide-react';
import {
  DEFAULT_BENCHMARK_DATASET_CONFIG,
  DOMAIN_CLASSIFICATION_TABLE,
  LEGACY_WEB_CATEGORY_MAP,
  SAFESEARCH_PROVIDERS,
  SUGGESTED_BENCHMARK_GROUPS,
  WEB_CATEGORIES_6,
  normalizeDomain,
  resolveDomainCatalogEntries,
  suggestDefaultWebCategory,
} from '../data/domainCatalog';
import {
  LOCK_EMERGENCY_NOTICE,
  PROTECTED_WEB_EXCEPTIONS,
} from '../data/safetyPolicy';
import {
  AgeProfileOption,
  AgeTierId,
  AppCategory,
  AppRule,
  CategoryBudgetRule,
  ChildRequest,
  createDefaultScheduleMatrix,
  ParentTab,
  RemoteCommandNotice,
  TaskRewardItem,
  WarningLevel,
  WebCategoryId,
  WebCategoryRule,
  WebPolicy,
  WeeklyUsageDay,
} from '../types';
import { AppIconTile, RemoteIconTile, RequestIconTile } from './AppIconTile';
import { PrivacyPolicyModal } from './PrivacyPolicyModal';
import type {
  AuditLogEntry,
  BenchmarkDatasetConfig,
  BenchmarkGroupId,
  CategoryBudgetInput,
  ChildProfileItem,
  CreateChildProfilePayload,
  CreateTaskRewardPayload,
  DeviceSummaryInfo,
  DnsBenchmarkResult,
  DnsProxyStats,
  DnsTestResult,
  DomainCatalogResponse,
  DomainCatalogRuleOverride,
  ParentAuthProfile,
  ParentDeviceSummary,
  ParentReportSummary,
  UpdateAgeProfilePayload,
  UpdateBenchmarkDatasetPayload,
  UpdateDeviceProfilePayload,
  UpsertDomainCatalogEntryPayload,
  WebSocketStatus,
} from '../client';

interface BlockActionOptions {
  enabled?: boolean;
  category?: AppCategory;
  reason?: string;
  durationLabel?: string;
  durationMinutes?: number;
  executableNames?: string[];
  sha256Hashes?: string[];
}

interface ParentAppProps {
  activeTab: ParentTab;
  onSelectTab: (tab: ParentTab) => void;
  apps: AppRule[];
  onToggleApp: (id: string, options?: BlockActionOptions) => Promise<void> | void;
  onRescanApps?: () => Promise<void> | void;
  webCategories: WebCategoryRule[];
  onChangeWebPolicy: (
    id: string,
    policy: WebPolicy,
    reason?: string
  ) => Promise<void> | void;
  safeSearchEnabled: boolean;
  onToggleSafeSearch: () => void;
  requests: ChildRequest[];
  onResolveRequest: (id: string, decision: 'approved' | 'rejected') => void;
  onSendRemoteCommand: (
    type: RemoteCommandNotice['type'],
    options?: {
      reason?: string;
      durationLabel?: string;
      durationMinutes?: number;
    }
  ) => Promise<boolean>;
  lastRemoteCommand: RemoteCommandNotice | null;
  lockedByParent: boolean;
  quotaLocked: boolean;
  weekdayLimitMinutes: number;
  weekendLimitMinutes: number;
  selectedAgeTier: AgeTierId;
  onSelectAgeTier: (
    tierOrPayload: AgeTierId | UpdateAgeProfilePayload,
    note?: string
  ) => Promise<void> | void;
  usedMinutesToday: number;
  dailyLimitMinutes: number;
  entertainmentRemaining: number;
  limitPausedToday: boolean;
  deviceInfo: DeviceSummaryInfo;
  weeklyUsage: WeeklyUsageDay[];
  reports: ParentReportSummary;
  ageProfiles: AgeProfileOption[];
  auditLogs: AuditLogEntry[];
  onUpdateDeviceProfile: (
    payload: UpdateDeviceProfilePayload
  ) => Promise<boolean> | Promise<void> | void;
  onRefreshAuditLogs: () => Promise<void> | void;
  scheduleMatrix: boolean[][];
  scheduleLocked: boolean;
  graceRemainingSeconds: number;
  activeWarningLevel: WarningLevel | null;
  isIdlePaused: boolean;
  clockTamperCount: number;
  lastClockTamperMessage: string | null;
  categoryBudgets: CategoryBudgetRule[];
  activeCategory: AppCategory | null;
  tasks: TaskRewardItem[];
  onUpdateScheduleMatrix: (
    matrix: boolean[][],
    note?: string
  ) => Promise<boolean> | void;
  onUpdateCategoryBudgets: (
    budgets: CategoryBudgetInput[],
    note?: string
  ) => Promise<boolean> | void;
  onCreateTask: (payload: CreateTaskRewardPayload) => Promise<boolean> | void;
  onReviewTask: (
    taskId: string,
    decision: 'approved' | 'rejected'
  ) => Promise<void> | void;
  onDeleteTask: (taskId: string) => Promise<void> | void;
  dnsStats?: DnsProxyStats | null;
  onApplyWebPreset?: (ageTier: AgeTierId) => Promise<void> | void;
  onTestDns?: (
    domain: string,
    qtype?: 'A' | 'AAAA' | 'CNAME'
  ) => Promise<DnsTestResult>;
  onRunDnsBenchmark?: () => Promise<DnsBenchmarkResult>;
  onGetDomainCatalog?: () => Promise<DomainCatalogResponse>;
  domainCatalogOverrides?: DomainCatalogRuleOverride[];
  benchmarkDataset?: BenchmarkDatasetConfig | null;
  onAddDomainCatalogEntry?: (
    payload: UpsertDomainCatalogEntryPayload
  ) => Promise<boolean> | boolean;
  onUpdateDomainCatalogEntry?: (
    payload: UpsertDomainCatalogEntryPayload
  ) => Promise<boolean> | boolean;
  onDeleteDomainCatalogEntry?: (domain: string) => Promise<boolean> | boolean;
  onResetDomainCatalog?: () => Promise<boolean> | boolean;
  onUpdateBenchmarkDataset?: (
    payload: UpdateBenchmarkDatasetPayload
  ) => Promise<boolean> | boolean;
  parentSyncState: 'loading' | 'ready' | 'error';
  parentSyncError: string | null;
  onRetrySync: () => void;
  pendingActionKey: string | null;
  actionError: string | null;
  actionSuccess: string | null;
  isMockMode: boolean;
  wsStatus: WebSocketStatus;
  serverUrl: string;
  activeDeviceId: string;
  devices: ParentDeviceSummary[];
  childrenList: ChildProfileItem[];
  selectedChildId: string;
  policyVersion?: number;
  policySignature?: string | null;
  onSelectDevice: (deviceId: string) => void;
  onSelectChild: (childId: string) => void;
  onCreateChild: (payload: CreateChildProfilePayload) => Promise<boolean> | void;
  onDeleteChild?: (childId: string) => Promise<boolean> | void;
  onRevokeDevice: (deviceId: string) => Promise<void> | void;
  onWipeChildData: (childId?: string) => Promise<void> | void;
  onOpenPairingModal: () => void;
  onOpenConnectionConfig: () => void;
  onOpenSecurityModal: () => void;
  parentProfile: ParentAuthProfile | null;
  onLogout: () => void;
}

function formatDuration(mins: number): string {
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  if (h === 0) return `${m}p`;
  if (m === 0) return `${h}g`;
  return `${h}g ${m}p`;
}

type DurationPresetId =
  | 'until_parent'
  | '15m'
  | '30m'
  | '60m'
  | '120m'
  | 'end_of_day'
  | 'custom';

function getDefaultAppBlockReason(app: AppRule): string {
  if (app.category === 'Game') {
    return 'Tạm khóa để con tập trung hoàn thành bài tập, xong bài hoặc cuối tuần sẽ mở lại.';
  }
  if (app.category === 'Giải trí') {
    return 'Đang trong giờ học hoặc hết hạn mức giải trí hôm nay, tạm khóa để con nghỉ mắt.';
  }
  if (app.category === 'Trình duyệt') {
    return 'Tạm khóa trình duyệt ngoài giờ tự học để con tránh xao nhãng.';
  }
  if (app.category === 'Khác') {
    return 'Tạm khóa theo thỏa thuận gia đình, con có thể gửi lời xin mở lại khi cần dùng.';
  }
  return 'Tạm khóa để con tập trung học tập, xong bài có thể gửi lời xin mở lại.';
}

function getDefaultWebReason(
  cat: WebCategoryRule,
  policy: 'block' | 'limit'
): string {
  const lower = `${cat.id} ${cat.name}`.toLowerCase();
  if (lower.includes('inappropriate') || lower.includes('không phù hợp') || lower.includes('gambl') || lower.includes('cờ bạc')) {
    return 'Trang web thuộc nhóm không phù hợp lứa tuổi / tiềm ẩn rủi ro an toàn cho trẻ.';
  }
  if (lower.includes('social') || lower.includes('mạng xã hội')) {
    return policy === 'limit'
      ? 'Chỉ dùng mạng xã hội sau khi hoàn thành bài học và trong khung giờ gia đình quy định.'
      : 'Mạng xã hội tạm chặn với lứa tuổi 6–11 để bảo vệ sự tập trung và an toàn trực tuyến.';
  }
  if (lower.includes('game') || lower.includes('trò chơi')) {
    return policy === 'limit'
      ? 'Trò chơi trên web bị giới hạn theo khung giờ giải trí gia đình.'
      : 'Các trang trò chơi tạm chặn để con dành thời gian cho bài học và vận động.';
  }
  if (lower.includes('entertainment') || lower.includes('giải trí') || lower.includes('video')) {
    return policy === 'limit'
      ? 'Nhóm giải trí chỉ mở trong khung giờ thư giãn theo thỏa thuận.'
      : 'Nội dung giải trí tạm khóa để con tập trung học tập.';
  }
  if (lower.includes('uncategorized') || lower.includes('chưa phân loại')) {
    return policy === 'limit'
      ? 'Trang web chưa phân loại cần hỏi ý kiến phụ huynh trước khi sử dụng.'
      : 'Trang web chưa được phân loại an toàn — mặc định chặn ở chế độ 6–11 tuổi.';
  }
  return policy === 'limit'
    ? `Danh mục “${cat.name}” được hạn chế theo khung giờ thỏa thuận gia đình.`
    : `Danh mục “${cat.name}” tạm khóa để bảo vệ an toàn cho con.`;
}

function getMinutesUntilEndOfDay(): number {
  const now = new Date();
  const target = new Date(now);
  target.setHours(21, 0, 0, 0);
  const diffMins = Math.round((target.getTime() - now.getTime()) / 60000);
  if (diffMins >= 15) return Math.min(diffMins, 720);
  return 180;
}

function resolveDurationSelection(
  preset: DurationPresetId,
  customMinutesInput: string
): { durationLabel: string; durationMinutes?: number } {
  switch (preset) {
    case '15m':
      return { durationLabel: 'Trong 15 phút', durationMinutes: 15 };
    case '30m':
      return { durationLabel: 'Trong 30 phút', durationMinutes: 30 };
    case '60m':
      return { durationLabel: 'Trong 1 giờ', durationMinutes: 60 };
    case '120m':
      return { durationLabel: 'Trong 2 giờ', durationMinutes: 120 };
    case 'end_of_day':
      return {
        durationLabel: 'Đến hết hôm nay (21:00)',
        durationMinutes: getMinutesUntilEndOfDay(),
      };
    case 'custom': {
      const parsed = Number.parseInt(customMinutesInput, 10);
      const safeMinutes =
        Number.isFinite(parsed) && parsed >= 1 && parsed <= 1440 ? parsed : 45;
      return {
        durationLabel: `Trong ${safeMinutes} phút`,
        durationMinutes: safeMinutes,
      };
    }
    case 'until_parent':
    default:
      return { durationLabel: 'Cho đến khi phụ huynh mở lại' };
  }
}

export function ParentApp({
  activeTab,
  onSelectTab,
  apps,
  onToggleApp,
  onRescanApps,
  webCategories,
  onChangeWebPolicy,
  safeSearchEnabled,
  onToggleSafeSearch,
  requests,
  onResolveRequest,
  onSendRemoteCommand,
  lastRemoteCommand,
  lockedByParent,
  quotaLocked,
  weekdayLimitMinutes,
  weekendLimitMinutes,
  selectedAgeTier,
  onSelectAgeTier,
  usedMinutesToday,
  dailyLimitMinutes,
  entertainmentRemaining,
  limitPausedToday,
  deviceInfo,
  weeklyUsage,
  reports,
  ageProfiles,
  auditLogs,
  onUpdateDeviceProfile,
  onRefreshAuditLogs,
  scheduleMatrix,
  scheduleLocked,
  graceRemainingSeconds,
  activeWarningLevel,
  isIdlePaused,
  clockTamperCount,
  lastClockTamperMessage,
  categoryBudgets,
  activeCategory,
  tasks,
  onUpdateScheduleMatrix,
  onUpdateCategoryBudgets,
  onCreateTask,
  onReviewTask,
  onDeleteTask,
  dnsStats,
  onApplyWebPreset,
  onTestDns,
  onRunDnsBenchmark,
  onGetDomainCatalog,
  domainCatalogOverrides,
  benchmarkDataset,
  onAddDomainCatalogEntry,
  onUpdateDomainCatalogEntry,
  onDeleteDomainCatalogEntry,
  onResetDomainCatalog,
  onUpdateBenchmarkDataset,
  parentSyncState,
  parentSyncError,
  onRetrySync,
  pendingActionKey,
  actionError,
  actionSuccess,
  isMockMode,
  wsStatus,
  serverUrl,
  activeDeviceId,
  devices,
  childrenList,
  selectedChildId,
  policyVersion,
  policySignature,
  onSelectDevice,
  onSelectChild,
  onCreateChild,
  onDeleteChild,
  onRevokeDevice,
  onWipeChildData,
  onOpenPairingModal,
  onOpenConnectionConfig,
  onOpenSecurityModal,
  parentProfile,
  onLogout,
}: ParentAppProps) {
  const [appFilter, setAppFilter] = useState<string>('Tất cả');
  const [showBlockedPreview, setShowBlockedPreview] = useState<boolean>(false);
  const [showAddChildForm, setShowAddChildForm] = useState<boolean>(false);
  const [newChildName, setNewChildName] = useState<string>('');
  const [newChildAge, setNewChildAge] = useState<string>('10');
  const [confirmDeleteChildId, setConfirmDeleteChildId] = useState<string | null>(null);
  const [confirmRevokeDeviceId, setConfirmRevokeDeviceId] = useState<string | null>(null);
  const [confirmWipeData, setConfirmWipeData] = useState<boolean>(false);
  const [showPrivacyModal, setShowPrivacyModal] = useState<boolean>(false);

  // Modal state for App blocking reason + duration
  const [appBlockTarget, setAppBlockTarget] = useState<AppRule | null>(null);
  const [appReasonInput, setAppReasonInput] = useState<string>('');
  const [appDurationPreset, setAppDurationPreset] =
    useState<DurationPresetId>('until_parent');
  const [appCustomMinutes, setAppCustomMinutes] = useState<string>('45');

  // Modal state for App executable names + SHA-256 hashes
  const [appFingerprintTarget, setAppFingerprintTarget] =
    useState<AppRule | null>(null);
  const [exeNamesInput, setExeNamesInput] = useState<string>('');
  const [sha256HashesInput, setSha256HashesInput] = useState<string>('');
  const [fingerprintError, setFingerprintError] = useState<string | null>(null);

  // DNS proxy tester, benchmark & 230-entry catalog states
  const [dnsQueryDomain, setDnsQueryDomain] = useState<string>('play.roblox.com');
  const [dnsQueryType, setDnsQueryType] = useState<'A' | 'AAAA' | 'CNAME'>('A');
  const [dnsTestResult, setDnsTestResult] = useState<DnsTestResult | null>(null);
  const [dnsTestBusy, setDnsTestBusy] = useState<boolean>(false);
  const [dnsBenchmarkResult, setDnsBenchmarkResult] =
    useState<DnsBenchmarkResult | null>(null);
  const [dnsBenchmarkBusy, setDnsBenchmarkBusy] = useState<boolean>(false);
  const [showBenchmarkDetails, setShowBenchmarkDetails] =
    useState<boolean>(false);
  const [showDomainCatalog, setShowDomainCatalog] = useState<boolean>(false);
  const [catalogSearch, setCatalogSearch] = useState<string>('');
  const [catalogCategoryFilter, setCatalogCategoryFilter] =
    useState<string>('all');
  const [catalogData, setCatalogData] = useState<DomainCatalogResponse | null>(
    null
  );

  // Domain classification catalog CRUD states
  const [newCatalogDomain, setNewCatalogDomain] = useState<string>('');
  const [newCatalogCategory, setNewCatalogCategory] =
    useState<WebCategoryId>('uncategorized');
  const [newCatalogCatManuallyPicked, setNewCatalogCatManuallyPicked] =
    useState<boolean>(false);
  const [newCatalogNote, setNewCatalogNote] = useState<string>('');
  const [catalogFormError, setCatalogFormError] = useState<string | null>(null);
  const [editingCatalogDomain, setEditingCatalogDomain] = useState<string | null>(
    null
  );
  const [editCatalogDomainValue, setEditCatalogDomainValue] =
    useState<string>('');
  const [editCatalogCategory, setEditCatalogCategory] =
    useState<WebCategoryId>('uncategorized');
  const [editCatalogNote, setEditCatalogNote] = useState<string>('');

  // Benchmark 6-group & 50/20 dataset editor states
  const [showBenchmarkEditor, setShowBenchmarkEditor] = useState<boolean>(false);
  const [benchmarkEditorSection, setBenchmarkEditorSection] = useState<
    'suggested' | 'block50' | 'edu20'
  >('suggested');
  const [benchmarkSelectedGroup, setBenchmarkSelectedGroup] =
    useState<BenchmarkGroupId>('social');
  const [newBenchmarkDomain, setNewBenchmarkDomain] = useState<string>('');
  const [benchmarkEditorError, setBenchmarkEditorError] = useState<string | null>(
    null
  );
  const [editingBenchmarkIdx, setEditingBenchmarkIdx] = useState<number | null>(
    null
  );
  const [editingBenchmarkValue, setEditingBenchmarkValue] = useState<string>('');

  // Modal state for Web filtering reason
  const [webReasonTarget, setWebReasonTarget] = useState<{
    cat: WebCategoryRule;
    policy: 'block' | 'limit';
  } | null>(null);
  const [webReasonInput, setWebReasonInput] = useState<string>('');

  // Modal state for Remote Lock Now reason + duration
  const [lockModalOpen, setLockModalOpen] = useState<boolean>(false);
  const [lockReasonInput, setLockReasonInput] = useState<string>(
    'Đã đến giờ nghỉ ngơi / hoàn thành việc gia đình.'
  );
  const [lockDurationPreset, setLockDurationPreset] =
    useState<DurationPresetId>('until_parent');
  const [lockCustomMinutes, setLockCustomMinutes] = useState<string>('30');

  // Editable child/device profile form states
  const [childNameInput, setChildNameInput] = useState<string>(
    deviceInfo.childName || ''
  );
  const [childAgeInput, setChildAgeInput] = useState<string>(
    deviceInfo.childAge > 0 ? String(deviceInfo.childAge) : '10'
  );
  const [deviceNameInput, setDeviceNameInput] = useState<string>(
    deviceInfo.deviceName || ''
  );
  const [profileNoteInput, setProfileNoteInput] = useState<string>('');
  const [profileValidationError, setProfileValidationError] = useState<
    string | null
  >(null);
  const [isRefreshingLogs, setIsRefreshingLogs] = useState<boolean>(false);

  // Editable policy & weekday/weekend quota states for selected age mode
  const activeTierProfile =
    ageProfiles.find((p) => p.id === selectedAgeTier) ?? ageProfiles[0];
  const [policyTitleInput, setPolicyTitleInput] = useState<string>(
    activeTierProfile?.title ?? 'Cân bằng'
  );
  const [weekdayLimitInput, setWeekdayLimitInput] = useState<string>(
    String(activeTierProfile?.weekdayLimitMinutes ?? weekdayLimitMinutes ?? 120)
  );
  const [weekendLimitInput, setWeekendLimitInput] = useState<string>(
    String(activeTierProfile?.weekendLimitMinutes ?? weekendLimitMinutes ?? 120)
  );
  const [policyBulletsInput, setPolicyBulletsInput] = useState<string>(
    (activeTierProfile?.bullets ?? []).join('\n')
  );
  const [resetUsageTodayInput, setResetUsageTodayInput] =
    useState<boolean>(false);
  const [policyEditorError, setPolicyEditorError] = useState<string | null>(
    null
  );

  // 7x48 Schedule matrix draft state
  const [draftScheduleMatrix, setDraftScheduleMatrix] = useState<boolean[][]>(
    () =>
      scheduleMatrix.length === 7
        ? scheduleMatrix.map((row) => [...row])
        : createDefaultScheduleMatrix(true)
  );
  const [scheduleDirty, setScheduleDirty] = useState<boolean>(false);
  const [scheduleClockTick, setScheduleClockTick] = useState<number>(0);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setScheduleClockTick((t) => t + 1);
    }, 30000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!scheduleDirty && scheduleMatrix.length === 7) {
      setDraftScheduleMatrix(scheduleMatrix.map((row) => [...row]));
    }
  }, [scheduleMatrix, scheduleDirty]);

  // Per-category budget draft state
  const DEFAULT_BUDGET_CATS: AppCategory[] = [
    'Học tập',
    'Trình duyệt',
    'Giải trí',
    'Game',
    'Khác',
  ];
  const [draftBudgets, setDraftBudgets] = useState<
    Record<AppCategory, { unlimited: boolean; minutes: string }>
  >({
    'Học tập': { unlimited: true, minutes: '120' },
    'Trình duyệt': { unlimited: false, minutes: '120' },
    'Giải trí': { unlimited: false, minutes: '60' },
    Game: { unlimited: false, minutes: '45' },
    Khác: { unlimited: true, minutes: '120' },
  });
  const [budgetsDirty, setBudgetsDirty] = useState<boolean>(false);

  useEffect(() => {
    if (budgetsDirty || categoryBudgets.length === 0) return;
    const next: Record<AppCategory, { unlimited: boolean; minutes: string }> = {
      'Học tập': { unlimited: true, minutes: '120' },
      'Trình duyệt': { unlimited: false, minutes: '120' },
      'Giải trí': { unlimited: false, minutes: '60' },
      Game: { unlimited: false, minutes: '45' },
      Khác: { unlimited: true, minutes: '120' },
    };
    for (const b of categoryBudgets) {
      if (DEFAULT_BUDGET_CATS.includes(b.category)) {
        next[b.category] = {
          unlimited: b.dailyLimitMinutes === null,
          minutes: String(b.dailyLimitMinutes ?? 60),
        };
      }
    }
    setDraftBudgets(next);
  }, [categoryBudgets, budgetsDirty]);

  // Task reward creation form states
  const [taskTitleInput, setTaskTitleInput] = useState<string>('');
  const [taskDescInput, setTaskDescInput] = useState<string>('');
  const [taskRewardInput, setTaskRewardInput] = useState<string>('15');
  const [taskFormError, setTaskFormError] = useState<string | null>(null);

  useEffect(() => {
    setChildNameInput(deviceInfo.childName || '');
    setChildAgeInput(
      deviceInfo.childAge > 0 ? String(deviceInfo.childAge) : '10'
    );
    setDeviceNameInput(deviceInfo.deviceName || '');
  }, [deviceInfo.childName, deviceInfo.childAge, deviceInfo.deviceName]);

  useEffect(() => {
    const matched =
      ageProfiles.find((p) => p.id === selectedAgeTier) ?? ageProfiles[0];
    if (!matched) return;
    setPolicyTitleInput(matched.title);
    setWeekdayLimitInput(
      String(matched.weekdayLimitMinutes ?? matched.dailyLimitMinutes)
    );
    setWeekendLimitInput(
      String(matched.weekendLimitMinutes ?? matched.dailyLimitMinutes)
    );
    setPolicyBulletsInput((matched.bullets ?? []).join('\n'));
    setPolicyEditorError(null);
  }, [selectedAgeTier, ageProfiles]);

  const handleSaveAgePolicySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanedTitle = policyTitleInput.trim();
    const parsedWd = Number.parseInt(weekdayLimitInput, 10);
    const parsedWe = Number.parseInt(weekendLimitInput, 10);
    const parsedBullets = policyBulletsInput
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);

    if (!cleanedTitle) {
      setPolicyEditorError('Vui lòng nhập tên chế độ quản lý.');
      return;
    }
    if (!Number.isInteger(parsedWd) || parsedWd < 1 || parsedWd > 720) {
      setPolicyEditorError('Hạn mức ngày thường hợp lệ từ 1 đến 720 phút.');
      return;
    }
    if (!Number.isInteger(parsedWe) || parsedWe < 1 || parsedWe > 720) {
      setPolicyEditorError('Hạn mức cuối tuần hợp lệ từ 1 đến 720 phút.');
      return;
    }
    if (parsedBullets.length === 0) {
      setPolicyEditorError(
        'Vui lòng nhập ít nhất 1 dòng nội dung chính sách thực tế áp dụng.'
      );
      return;
    }

    setPolicyEditorError(null);
    await onSelectAgeTier({
      ageTier: selectedAgeTier,
      title: cleanedTitle,
      weekdayLimitMinutes: parsedWd,
      weekendLimitMinutes: parsedWe,
      bullets: parsedBullets,
      resetUsageToday: resetUsageTodayInput,
      note: profileNoteInput.trim() || undefined,
    });
    setResetUsageTodayInput(false);
    if (profileNoteInput.trim()) {
      setProfileNoteInput('');
    }
  };

  const handleSaveProfileSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanedName = childNameInput.trim();
    const cleanedDevice = deviceNameInput.trim();
    const parsedAge = Number.parseInt(childAgeInput, 10);
    if (!cleanedName) {
      setProfileValidationError('Vui lòng nhập tên của con.');
      return;
    }
    if (!Number.isInteger(parsedAge) || parsedAge < 3 || parsedAge > 18) {
      setProfileValidationError('Độ tuổi hợp lệ từ 3 đến 18 tuổi.');
      return;
    }
    if (!cleanedDevice) {
      setProfileValidationError('Vui lòng nhập tên thiết bị của con.');
      return;
    }
    setProfileValidationError(null);
    const result = await onUpdateDeviceProfile({
      childName: cleanedName,
      childAge: parsedAge,
      deviceName: cleanedDevice,
      note: profileNoteInput.trim() || undefined,
    });
    if (result !== false) {
      setProfileNoteInput('');
    }
  };

  const handleRefreshLogsClick = async () => {
    setIsRefreshingLogs(true);
    try {
      await onRefreshAuditLogs();
    } finally {
      setIsRefreshingLogs(false);
    }
  };

  const pendingCount = requests.filter((r) => r.status === 'pending').length;
  const submittedTasksCount = tasks.filter(
    (t) => t.status === 'submitted'
  ).length;

  const navItems: {
    id: ParentTab;
    label: string;
    icon: React.ReactNode;
    badge?: number;
  }[] = [
    {
      id: 'overview',
      label: 'Tổng quan',
      icon: <Home className="w-[18px] h-[18px]" />,
    },
    {
      id: 'apps',
      label: 'Ứng dụng & Khung giờ',
      icon: <Puzzle className="w-[18px] h-[18px]" />,
    },
    {
      id: 'webfilter',
      label: 'Lọc web',
      icon: <Globe className="w-[18px] h-[18px]" />,
    },
    {
      id: 'reports',
      label: 'Báo cáo',
      icon: <BarChart3 className="w-[18px] h-[18px]" />,
    },
    {
      id: 'requests',
      label: 'Yêu cầu & Nhiệm vụ',
      icon: <Hand className="w-[18px] h-[18px]" />,
      badge: pendingCount + submittedTasksCount,
    },
    {
      id: 'remote',
      label: 'Điều khiển từ xa',
      icon: <Radio className="w-[18px] h-[18px]" />,
    },
    {
      id: 'profile',
      label: 'Hồ sơ & Độ tuổi',
      icon: <UserCheck className="w-[18px] h-[18px]" />,
    },
  ];

  const openAppBlockModal = (app: AppRule) => {
    setAppBlockTarget(app);
    setAppReasonInput(app.blockReason?.trim() || getDefaultAppBlockReason(app));
    const label = app.blockDurationLabel ?? '';
    const customMatch = label.match(/^Trong\s+(\d+)\s+phút$/i);
    if (label.includes('30 phút')) {
      setAppDurationPreset('30m');
      setAppCustomMinutes('45');
    } else if (label.includes('1 giờ')) {
      setAppDurationPreset('60m');
      setAppCustomMinutes('45');
    } else if (label.includes('2 giờ')) {
      setAppDurationPreset('120m');
      setAppCustomMinutes('45');
    } else if (label.includes('hết hôm nay')) {
      setAppDurationPreset('end_of_day');
      setAppCustomMinutes('45');
    } else if (customMatch) {
      setAppDurationPreset('custom');
      setAppCustomMinutes(customMatch[1]);
    } else {
      setAppDurationPreset('until_parent');
      setAppCustomMinutes('45');
    }
  };

  const handleAppSwitchClick = async (app: AppRule) => {
    if (!app.enabled) {
      await onToggleApp(app.id, { enabled: true });
      return;
    }
    openAppBlockModal(app);
  };

  const handleConfirmAppBlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!appBlockTarget) return;
    const { durationLabel, durationMinutes } = resolveDurationSelection(
      appDurationPreset,
      appCustomMinutes
    );
    const reason =
      appReasonInput.trim() || getDefaultAppBlockReason(appBlockTarget);
    const targetId = appBlockTarget.id;
    setAppBlockTarget(null);
    await onToggleApp(targetId, {
      enabled: false,
      reason,
      durationLabel,
      durationMinutes,
    });
  };

  const openFingerprintModal = (app: AppRule) => {
    setAppFingerprintTarget(app);
    setExeNamesInput((app.executableNames ?? []).join(', '));
    setSha256HashesInput((app.sha256Hashes ?? []).join('\n'));
    setFingerprintError(null);
  };

  const handleConfirmFingerprint = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!appFingerprintTarget) return;
    const parsedExes = exeNamesInput
      .split(/[\s,;]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const rawHashes = sha256HashesInput
      .split(/[\s,;]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const invalidHash = rawHashes.find((h) => !/^[0-9a-f]{64}$/.test(h));
    if (invalidHash) {
      setFingerprintError(
        `Mã băm SHA-256 không hợp lệ (cần đúng 64 ký tự hex): ${invalidHash}`
      );
      return;
    }
    const target = appFingerprintTarget;
    setAppFingerprintTarget(null);
    setFingerprintError(null);
    await onToggleApp(target.id, {
      enabled: target.enabled,
      reason: target.blockReason ?? undefined,
      durationLabel: target.blockDurationLabel ?? undefined,
      executableNames: parsedExes,
      sha256Hashes: rawHashes,
    });
  };

  const webFilterPolicySignature = JSON.stringify({
    wc: webCategories.map((c) => [
      LEGACY_WEB_CATEGORY_MAP[c.id] ?? c.id,
      c.policy,
    ]),
    ss: safeSearchEnabled,
    age: selectedAgeTier,
    ov: (domainCatalogOverrides ?? []).map((o) => [
      normalizeDomain(o.domain),
      o.categoryId,
      Boolean(o.deleted),
    ]),
  });
  const lastDnsPolicySigRef = useRef<string>(webFilterPolicySignature);

  const handleRunDnsTestClick = async (
    overrideDomain?: string,
    overrideType?: 'A' | 'AAAA' | 'CNAME'
  ) => {
    if (!onTestDns) return;
    const targetDomain = (overrideDomain ?? dnsQueryDomain).trim();
    if (!targetDomain) return;
    const targetType = overrideType ?? dnsQueryType;
    if (overrideDomain) setDnsQueryDomain(overrideDomain);
    if (overrideType) setDnsQueryType(overrideType);
    lastDnsPolicySigRef.current = webFilterPolicySignature;
    setDnsTestBusy(true);
    try {
      const res = await onTestDns(targetDomain, targetType);
      setDnsTestResult(res);
    } finally {
      setDnsTestBusy(false);
    }
  };

  useEffect(() => {
    if (!onTestDns || !dnsTestResult) {
      lastDnsPolicySigRef.current = webFilterPolicySignature;
      return;
    }
    if (lastDnsPolicySigRef.current === webFilterPolicySignature) {
      return;
    }
    lastDnsPolicySigRef.current = webFilterPolicySignature;
    const qtypeToRun =
      (dnsTestResult.wireResponse?.qtype as 'A' | 'AAAA' | 'CNAME' | undefined) ??
      dnsTestResult.qtype ??
      dnsQueryType;
    let cancelled = false;
    onTestDns(dnsTestResult.domain, qtypeToRun)
      .then((res) => {
        if (!cancelled) {
          setDnsTestResult(res);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [webFilterPolicySignature, dnsTestResult, dnsQueryType, onTestDns]);

  const handleRunBenchmarkClick = async () => {
    if (!onRunDnsBenchmark || dnsBenchmarkBusy) return;
    setDnsBenchmarkBusy(true);
    try {
      const res = await onRunDnsBenchmark();
      setDnsBenchmarkResult(res);
    } finally {
      setDnsBenchmarkBusy(false);
    }
  };

  const handleToggleCatalogClick = async () => {
    const nextOpen = !showDomainCatalog;
    setShowDomainCatalog(nextOpen);
    if (nextOpen && !catalogData && onGetDomainCatalog) {
      try {
        const res = await onGetDomainCatalog();
        setCatalogData(res);
      } catch {
        // Fallback to static DOMAIN_CLASSIFICATION_TABLE in bundle
      }
    }
  };

  const refreshCatalogFromServer = async () => {
    if (!onGetDomainCatalog) return;
    try {
      const res = await onGetDomainCatalog();
      setCatalogData(res);
    } catch {
      // Snapshot overrides already update client list immediately
    }
  };

  const handleAddCatalogSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!onAddDomainCatalogEntry) return;
    const clean = normalizeDomain(newCatalogDomain);
    if (!clean || !clean.includes('.') || /\s/.test(clean)) {
      setCatalogFormError('Vui lòng nhập tên miền hợp lệ (VD: example.com).');
      return;
    }
    setCatalogFormError(null);
    const ok = await onAddDomainCatalogEntry({
      domain: clean,
      categoryId: newCatalogCategory,
      note: newCatalogNote.trim(),
    });
    if (ok) {
      setNewCatalogDomain('');
      setNewCatalogNote('');
      setNewCatalogCategory('uncategorized');
      setNewCatalogCatManuallyPicked(false);
      await refreshCatalogFromServer();
    }
  };

  const handleQuickCategoryChange = async (
    domain: string,
    note: string,
    categoryId: WebCategoryId
  ) => {
    if (!onUpdateDomainCatalogEntry) return;
    setCatalogFormError(null);
    const ok = await onUpdateDomainCatalogEntry({
      domain,
      originalDomain: domain,
      categoryId,
      note,
    });
    if (ok) {
      await refreshCatalogFromServer();
    }
  };

  const handleSaveCatalogEdit = async (originalDomain: string) => {
    if (!onUpdateDomainCatalogEntry) return;
    const clean = normalizeDomain(editCatalogDomainValue);
    if (!clean || !clean.includes('.') || /\s/.test(clean)) {
      setCatalogFormError('Tên miền chỉnh sửa không hợp lệ (VD: example.com).');
      return;
    }
    setCatalogFormError(null);
    const ok = await onUpdateDomainCatalogEntry({
      domain: clean,
      originalDomain,
      categoryId: editCatalogCategory,
      note: editCatalogNote.trim(),
    });
    if (ok) {
      setEditingCatalogDomain(null);
      await refreshCatalogFromServer();
    }
  };

  const handleDeleteCatalogEntryClick = async (domain: string) => {
    if (!onDeleteDomainCatalogEntry) return;
    setCatalogFormError(null);
    const ok = await onDeleteDomainCatalogEntry(domain);
    if (ok) {
      if (editingCatalogDomain === domain) {
        setEditingCatalogDomain(null);
      }
      await refreshCatalogFromServer();
    }
  };

  const handleResetCatalogClick = async () => {
    if (!onResetDomainCatalog) return;
    setCatalogFormError(null);
    const ok = await onResetDomainCatalog();
    if (ok) {
      setEditingCatalogDomain(null);
      await refreshCatalogFromServer();
    }
  };

  const activeBenchmarkDataset: BenchmarkDatasetConfig =
    benchmarkDataset ?? DEFAULT_BENCHMARK_DATASET_CONFIG;

  const getCurrentBenchmarkDomainList = (): string[] => {
    if (benchmarkEditorSection === 'block50') {
      return activeBenchmarkDataset.block50Domains ?? [];
    }
    if (benchmarkEditorSection === 'edu20') {
      return activeBenchmarkDataset.edu20Domains ?? [];
    }
    return activeBenchmarkDataset.suggestedGroups?.[benchmarkSelectedGroup] ?? [];
  };

  const commitBenchmarkList = async (nextList: string[]): Promise<boolean> => {
    if (!onUpdateBenchmarkDataset) return false;
    const payload: UpdateBenchmarkDatasetPayload =
      benchmarkEditorSection === 'block50'
        ? { block50Domains: nextList }
        : benchmarkEditorSection === 'edu20'
        ? { edu20Domains: nextList }
        : {
            suggestedGroups: {
              [benchmarkSelectedGroup]: nextList,
            },
          };
    const ok = await onUpdateBenchmarkDataset(payload);
    if (ok && dnsBenchmarkResult && onRunDnsBenchmark) {
      try {
        const refreshed = await onRunDnsBenchmark();
        setDnsBenchmarkResult(refreshed);
      } catch {
        // Ignore auto-refresh error
      }
    }
    return Boolean(ok);
  };

  const handleAddBenchmarkDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = normalizeDomain(newBenchmarkDomain);
    if (!clean || !clean.includes('.') || /\s/.test(clean)) {
      setBenchmarkEditorError('Vui lòng nhập tên miền hợp lệ (VD: example.com).');
      return;
    }
    const curr = getCurrentBenchmarkDomainList();
    if (curr.includes(clean)) {
      setBenchmarkEditorError('Tên miền này đã có trong danh sách kiểm thử đang chọn.');
      return;
    }
    setBenchmarkEditorError(null);
    const ok = await commitBenchmarkList([clean, ...curr]);
    if (ok) {
      setNewBenchmarkDomain('');
    }
  };

  const handleSaveBenchmarkEdit = async (idx: number) => {
    const clean = normalizeDomain(editingBenchmarkValue);
    if (!clean || !clean.includes('.') || /\s/.test(clean)) {
      setBenchmarkEditorError('Tên miền chỉnh sửa không hợp lệ.');
      return;
    }
    const curr = getCurrentBenchmarkDomainList();
    if (curr.some((item, itemIdx) => itemIdx !== idx && item === clean)) {
      setBenchmarkEditorError('Tên miền này đã trùng với mục khác trong danh sách.');
      return;
    }
    setBenchmarkEditorError(null);
    const next = curr.map((item, itemIdx) => (itemIdx === idx ? clean : item));
    const ok = await commitBenchmarkList(next);
    if (ok) {
      setEditingBenchmarkIdx(null);
    }
  };

  const handleDeleteBenchmarkDomain = async (idx: number) => {
    const curr = getCurrentBenchmarkDomainList();
    if (
      (benchmarkEditorSection === 'block50' ||
        benchmarkEditorSection === 'edu20') &&
      curr.length <= 1
    ) {
      setBenchmarkEditorError('Danh sách kiểm chuẩn cần giữ lại ít nhất 1 tên miền.');
      return;
    }
    setBenchmarkEditorError(null);
    const next = curr.filter((_, itemIdx) => itemIdx !== idx);
    const ok = await commitBenchmarkList(next);
    if (ok) {
      setEditingBenchmarkIdx(null);
    }
  };

  const handleResetBenchmarkDatasetClick = async () => {
    if (!onUpdateBenchmarkDataset) return;
    setBenchmarkEditorError(null);
    setEditingBenchmarkIdx(null);
    const ok = await onUpdateBenchmarkDataset({ resetToDefault: true });
    if (ok && dnsBenchmarkResult && onRunDnsBenchmark) {
      try {
        const refreshed = await onRunDnsBenchmark();
        setDnsBenchmarkResult(refreshed);
      } catch {
        // Ignore auto-refresh error
      }
    }
  };

  const openWebPolicyModal = (
    cat: WebCategoryRule,
    policy: 'block' | 'limit'
  ) => {
    setWebReasonTarget({ cat, policy });
    setWebReasonInput(cat.reason?.trim() || getDefaultWebReason(cat, policy));
  };

  const handleWebPolicySelect = async (
    cat: WebCategoryRule,
    policy: WebPolicy
  ) => {
    if (policy === 'allow') {
      await onChangeWebPolicy(cat.id, 'allow');
      return;
    }
    openWebPolicyModal(cat, policy);
  };

  const handleConfirmWebReason = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!webReasonTarget) return;
    const { cat, policy } = webReasonTarget;
    const reason = webReasonInput.trim() || getDefaultWebReason(cat, policy);
    setWebReasonTarget(null);
    await onChangeWebPolicy(cat.id, policy, reason);
  };

  const handleRemoteClick = async (type: RemoteCommandNotice['type']) => {
    if (type === 'lock_now') {
      setLockReasonInput('Đã đến giờ nghỉ ngơi / hoàn thành việc gia đình.');
      setLockDurationPreset('until_parent');
      setLockCustomMinutes('30');
      setLockModalOpen(true);
      return;
    }
    await onSendRemoteCommand(type);
  };

  const handleConfirmLockNow = async (e: React.FormEvent) => {
    e.preventDefault();
    const { durationLabel, durationMinutes } = resolveDurationSelection(
      lockDurationPreset,
      lockCustomMinutes
    );
    const reason =
      lockReasonInput.trim() ||
      'Đã đến giờ nghỉ ngơi / hoàn thành việc gia đình.';
    setLockModalOpen(false);
    await onSendRemoteCommand('lock_now', {
      reason,
      durationLabel,
      durationMinutes,
    });
  };

  const usedPercent = Math.min(
    100,
    Math.round((usedMinutesToday / dailyLimitMinutes) * 100)
  );
  const entertainmentTotal = 60;
  const entertainmentUsedPercent = Math.min(
    100,
    Math.round(
      ((entertainmentTotal - entertainmentRemaining) / entertainmentTotal) * 100
    )
  );

  const gameApp = apps.find((a) => a.id === 'app-puzzle');
  const mathApp = apps.find((a) => a.id === 'app-math');

  const filteredApps =
    appFilter === 'Tất cả'
      ? apps
      : apps.filter((a) => a.category === appFilter);

  // Donut chart segments for Reports tab
  const reportPalette = ['#0D9488', '#0284C7', '#F59E0B', '#6366F1'];
  const reportRadius = 46;
  const reportCircumference = 2 * Math.PI * reportRadius;
  let cumulativePercent = 0;

  const hasPairedDevice =
    isMockMode || (devices.length > 0 && deviceInfo.paired !== false);
  const displayChildName = deviceInfo.childName || 'con';

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[256px_1fr] gap-6 items-start">
      {/* Left Sidebar Navigation */}
      <aside className="space-y-4">
        <div className="bg-white rounded-2xl border border-[#DFEAEE] p-4 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
          <div className="flex items-center gap-3 pb-4 mb-3 border-b border-[#EEF3F6]">
            <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-[#102A43] to-[#1D4E75] text-white font-display font-bold text-sm flex items-center justify-center shrink-0 shadow-xs">
              PH
            </div>
            <div className="min-w-0">
              <div className="font-display font-bold text-[15px] text-[#102A43] truncate">
                {parentProfile?.fullName || 'Phụ huynh'}
              </div>
              <div className="text-[12px] text-[#64748B] truncate">
                {parentProfile?.totpEnabled
                  ? 'Quản trị · Đã bật TOTP 2FA'
                  : 'Quản trị · Chưa bật 2FA'}
              </div>
            </div>
          </div>

          <nav className="space-y-1" aria-label="Menu phụ huynh">
            {navItems.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectTab(item.id)}
                  className={`w-full flex items-center justify-between gap-2.5 px-3.5 py-2.5 rounded-xl text-[13.5px] font-semibold transition-all cursor-pointer text-left ${
                    isActive
                      ? 'bg-[#0F766E] text-white shadow-[0_4px_12px_-2px_rgba(15,118,110,0.35)]'
                      : 'text-[#334155] hover:bg-[#F1F6F9] hover:text-[#0F766E]'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <span
                      className={`shrink-0 ${
                        isActive ? 'text-[#99F6E4]' : 'text-[#64748B]'
                      }`}
                    >
                      {item.icon}
                    </span>
                    <span className="truncate">{item.label}</span>
                  </span>
                  {typeof item.badge === 'number' && item.badge > 0 && (
                    <span
                      className={`w-5 h-5 rounded-full text-[11px] font-bold flex items-center justify-center shrink-0 tabular-nums ${
                        isActive
                          ? 'bg-white text-[#E11D48]'
                          : 'bg-[#E11D48] text-white'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Connected Child & 1:n:m Device Switcher + 8-Char Pairing Card */}
        <div className="rounded-2xl bg-gradient-to-br from-[#F0FDFA] to-[#ECFEFF] border border-[#CCFBF1] p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 text-[12px] font-bold text-[#0F766E]">
              <Laptop className="w-3.5 h-3.5" />
              <span>Gia đình 1 : n trẻ : m máy</span>
            </span>
            {!hasPairedDevice ? (
              <span className="inline-flex items-center gap-1 text-[11.5px] font-semibold text-[#B45309]">
                <span className="w-1.5 h-1.5 rounded-full bg-[#F59E0B]" />
                Chưa ghép đôi
              </span>
            ) : (
              <span
                className={`inline-flex items-center gap-1 text-[11.5px] font-semibold ${
                  deviceInfo.online ? 'text-[#059669]' : 'text-[#64748B]'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    deviceInfo.online ? 'bg-[#10B981]' : 'bg-[#94A3B8]'
                  }`}
                />
                {deviceInfo.online ? 'Online' : 'Offline'}
              </span>
            )}
          </div>

          {/* 1:n Child Switcher & Add Child */}
          <div className="space-y-1.5 pt-0.5 border-b border-[#CCFBF1]/80 pb-2.5">
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor="parent-child-selector"
                className="text-[11px] font-bold uppercase tracking-wide text-[#475569]"
              >
                Hồ sơ trẻ ({childrenList.length})
              </label>
              <button
                type="button"
                onClick={() => {
                  setConfirmDeleteChildId(null);
                  setShowAddChildForm((v) => !v);
                }}
                className="text-[11.5px] font-semibold text-[#0F766E] hover:underline cursor-pointer"
              >
                {showAddChildForm ? 'Đóng' : '+ Thêm bé'}
              </button>
            </div>
            {childrenList.length > 0 && (() => {
              const activeDropdownChild =
                childrenList.find((c) => c.id === selectedChildId) ?? childrenList[0];
              return (
                <div className="space-y-1.5">
                  <div className="flex items-center gap-1.5">
                    <select
                      id="parent-child-selector"
                      value={activeDropdownChild?.id || ''}
                      onChange={(e) => {
                        setConfirmDeleteChildId(null);
                        onSelectChild(e.target.value);
                      }}
                      className="flex-1 min-w-0 rounded-xl border border-[#99F6E4] bg-white px-2.5 py-1.5 text-[12px] font-semibold text-[#102A43] focus:outline-none focus:border-[#0F766E] cursor-pointer"
                    >
                      {childrenList.map((child) => (
                        <option key={child.id} value={child.id}>
                          Bé {child.name} ({child.age} tuổi) · {child.deviceCount} máy
                        </option>
                      ))}
                    </select>
                    {onDeleteChild && activeDropdownChild && (
                      <button
                        type="button"
                        onClick={() =>
                          setConfirmDeleteChildId((prev) =>
                            prev === activeDropdownChild.id ? null : activeDropdownChild.id
                          )
                        }
                        title={`Xóa hồ sơ Bé ${activeDropdownChild.name}`}
                        aria-label={`Xóa hồ sơ Bé ${activeDropdownChild.name}`}
                        className="w-8 h-8 rounded-xl border border-[#FECDD3] bg-white hover:bg-[#FFF1F2] text-[#BE123C] flex items-center justify-center shrink-0 cursor-pointer transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                  {onDeleteChild &&
                    activeDropdownChild &&
                    confirmDeleteChildId === activeDropdownChild.id && (
                      <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] p-2 space-y-1.5">
                        <div className="text-[11px] font-medium text-[#881337] leading-snug">
                          Xóa hồ sơ{' '}
                          <strong className="font-semibold">
                            Bé {activeDropdownChild.name} ({activeDropdownChild.age} tuổi)
                          </strong>
                          ?
                          {activeDropdownChild.deviceCount > 0 && (
                            <span>
                              {' '}
                              {activeDropdownChild.deviceCount} thiết bị đang ghép đôi của bé sẽ bị gỡ &amp; xóa dữ liệu.
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={
                              pendingActionKey === `delete-child-${activeDropdownChild.id}`
                            }
                            onClick={async () => {
                              const ok = await onDeleteChild(activeDropdownChild.id);
                              if (ok !== false) {
                                setConfirmDeleteChildId(null);
                              }
                            }}
                            className="flex-1 py-1 rounded-lg bg-[#E11D48] text-white text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                          >
                            {pendingActionKey === `delete-child-${activeDropdownChild.id}`
                              ? 'Đang xóa...'
                              : 'Xác nhận xóa'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteChildId(null)}
                            className="px-2.5 py-1 rounded-lg bg-white border border-[#CBD5E1] text-[11px] font-semibold text-[#475569] cursor-pointer"
                          >
                            Hủy
                          </button>
                        </div>
                      </div>
                    )}
                </div>
              );
            })()}
            {showAddChildForm && (
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const cleanName = newChildName.trim();
                  const parsedAge = Number.parseInt(newChildAge, 10);
                  if (!cleanName || !Number.isInteger(parsedAge) || parsedAge < 3 || parsedAge > 18) {
                    return;
                  }
                  const ok = await onCreateChild({
                    name: cleanName,
                    age: parsedAge,
                  });
                  if (ok !== false) {
                    setNewChildName('');
                    setNewChildAge('10');
                    setShowAddChildForm(false);
                  }
                }}
                className="rounded-xl bg-white border border-[#CCFBF1] p-2.5 space-y-2"
              >
                <div className="grid grid-cols-[1fr_64px] gap-1.5">
                  <input
                    type="text"
                    maxLength={60}
                    value={newChildName}
                    onChange={(e) => setNewChildName(e.target.value)}
                    placeholder="Tên bé..."
                    className="rounded-lg border border-[#CBD5E1] px-2 py-1 text-[12px] text-[#102A43]"
                  />
                  <input
                    type="number"
                    min={3}
                    max={18}
                    value={newChildAge}
                    onChange={(e) => setNewChildAge(e.target.value)}
                    aria-label="Tuổi của bé"
                    className="rounded-lg border border-[#CBD5E1] px-2 py-1 text-[12px] text-[#102A43] tabular-nums"
                  />
                </div>
                <button
                  type="submit"
                  disabled={pendingActionKey === 'create-child' || !newChildName.trim()}
                  className="w-full py-1.5 rounded-lg bg-[#0F766E] text-white text-[11.5px] font-semibold cursor-pointer disabled:opacity-50"
                >
                  Lưu hồ sơ trẻ
                </button>
              </form>
            )}
          </div>

          {(() => {
            const selectedChildObj =
              childrenList.find((c) => c.id === selectedChildId) ?? null;
            const childDevices = selectedChildObj
              ? devices.filter((d) => d.childId === selectedChildObj.id)
              : devices;
            const visibleDevices = selectedChildObj ? childDevices : devices;
            const showingSelectedChildEmpty =
              Boolean(selectedChildObj) && childDevices.length === 0;

            return (
              <>
                {!hasPairedDevice || showingSelectedChildEmpty ? (
                  <>
                    <div className="text-[13.5px] font-display font-bold text-[#102A43]">
                      {selectedChildObj
                        ? `Bé ${selectedChildObj.name} · ${selectedChildObj.age} tuổi`
                        : 'Chưa có thiết bị nào'}
                    </div>
                    <div className="text-[12px] text-[#64748B] leading-relaxed">
                      {selectedChildObj
                        ? `Bé ${selectedChildObj.name} chưa có máy nào được ghép đôi. Hãy bấm nút bên dưới để tạo mã 8 ký tự cho máy của bé.`
                        : 'Hãy tạo mã 8 ký tự để ghép đôi với OGK-Agent trên máy của trẻ.'}
                    </div>
                  </>
                ) : (
                  <>
                    <div className="text-[13.5px] font-display font-bold text-[#102A43]">
                      Bé {deviceInfo.childName} · {deviceInfo.childAge} tuổi
                    </div>
                    <div className="text-[12px] text-[#475569] truncate font-mono-num">
                      {deviceInfo.deviceName} · {activeDeviceId}
                    </div>
                    {policySignature && (
                      <div
                        title={policySignature}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-white/90 border border-[#99F6E4] text-[10.5px] font-semibold text-[#0F766E] font-mono-num"
                      >
                        <ShieldCheck className="w-3 h-3 shrink-0" />
                        <span>
                          HMAC-SHA256 v{policyVersion ?? 1}
                        </span>
                      </div>
                    )}
                    {visibleDevices.length > 0 && (
                      <div className="space-y-1.5">
                        <label
                          htmlFor="parent-device-selector"
                          className="sr-only"
                        >
                          Chọn thiết bị của con
                        </label>
                        <select
                          id="parent-device-selector"
                          value={activeDeviceId}
                          onChange={(e) => {
                            setConfirmRevokeDeviceId(null);
                            onSelectDevice(e.target.value);
                          }}
                          className="w-full rounded-xl border border-[#99F6E4] bg-white px-2.5 py-1.5 text-[12px] font-semibold text-[#102A43] focus:outline-none focus:border-[#0F766E] cursor-pointer"
                        >
                          {visibleDevices.map((dev) => {
                            const statusLabel = dev.online ? 'Online' : 'Offline';
                            return (
                              <option key={dev.deviceId} value={dev.deviceId}>
                                {dev.deviceName} ({dev.deviceId}) · {statusLabel}
                              </option>
                            );
                          })}
                          {activeDeviceId &&
                            !visibleDevices.some((d) => d.deviceId === activeDeviceId) && (
                              <option value={activeDeviceId}>
                                {deviceInfo.deviceName} ({activeDeviceId})
                              </option>
                            )}
                        </select>

                        {activeDeviceId && (
                          confirmRevokeDeviceId === activeDeviceId ? (
                            <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] p-2 space-y-1.5">
                              <div className="text-[11px] font-medium text-[#881337]">
                                Gỡ máy &amp; thu hồi token thiết bị {activeDeviceId}?
                              </div>
                              <div className="flex items-center gap-1.5">
                                <button
                                  type="button"
                                  disabled={pendingActionKey === `revoke-${activeDeviceId}`}
                                  onClick={async () => {
                                    setConfirmRevokeDeviceId(null);
                                    await onRevokeDevice(activeDeviceId);
                                  }}
                                  className="flex-1 py-1 rounded-lg bg-[#E11D48] text-white text-[11px] font-semibold cursor-pointer disabled:opacity-50"
                                >
                                  Xác nhận gỡ
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmRevokeDeviceId(null)}
                                  className="px-2.5 py-1 rounded-lg bg-white border border-[#CBD5E1] text-[11px] font-semibold text-[#475569] cursor-pointer"
                                >
                                  Hủy
                                </button>
                              </div>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmRevokeDeviceId(activeDeviceId)}
                              className="w-full inline-flex items-center justify-center gap-1 px-2.5 py-1 rounded-lg bg-white/80 hover:bg-[#FFF1F2] border border-[#FECDD3] text-[11.5px] font-semibold text-[#BE123C] cursor-pointer transition-colors"
                            >
                              <Trash2 className="w-3 h-3" />
                              <span>Gỡ &amp; thu hồi thiết bị này</span>
                            </button>
                          )
                        )}
                      </div>
                    )}
                  </>
                )}
                <div className="pt-0.5">
                  <button
                    type="button"
                    onClick={onOpenPairingModal}
                    className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[12.5px] font-semibold transition-colors cursor-pointer shadow-2xs"
                  >
                    <Laptop className="w-3.5 h-3.5" />
                    <span>
                      {selectedChildObj
                        ? `Ghép đôi máy cho Bé ${selectedChildObj.name}`
                        : 'Ghép đôi máy trẻ (Mã 8 ký tự)'}
                    </span>
                  </button>
                </div>
              </>
            );
          })()}
        </div>

        {/* Separated Parent Session / OGK-Server / Mock Exit Card */}
        <div className="rounded-2xl bg-white border border-[#DFEAEE] p-4 space-y-2.5 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11.5px] font-bold uppercase tracking-wide text-[#64748B]">
              Phiên Phụ huynh
            </span>
            <span
              className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                isMockMode
                  ? 'bg-[#FEF3C7] text-[#B45309]'
                  : 'bg-[#D1FAE5] text-[#065F46]'
              }`}
            >
              {isMockMode ? 'Mock' : `WS: ${wsStatus}`}
            </span>
          </div>
          <div className="text-[12px] text-[#475569] truncate">
            {isMockMode
              ? 'Đang chạy dữ liệu Mock (VITE_USE_MOCK)'
              : serverUrl || 'Chưa cấu hình OGK-Server'}
          </div>
          <div className="flex flex-col gap-2 pt-0.5">
            <button
              type="button"
              onClick={onOpenSecurityModal}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#F0FDFA] hover:bg-[#CCFBF1]/60 border border-[#99F6E4] text-[#0F766E] text-[12.5px] font-semibold transition-colors cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Bảo mật &amp; TOTP 2FA</span>
            </button>
            <button
              type="button"
              onClick={() => setShowPrivacyModal(true)}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#F8FAFC] hover:bg-[#F1F5F9] border border-[#E2E8F0] text-[#102A43] text-[12.5px] font-semibold transition-colors cursor-pointer"
            >
              <FileText className="w-3.5 h-3.5 text-[#0F766E]" />
              <span>Quyền riêng tư (PRIVACY.md)</span>
            </button>
            <button
              type="button"
              onClick={onOpenConnectionConfig}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#F8FAFC] hover:bg-[#F1F5F9] border border-[#E2E8F0] text-[#102A43] text-[12.5px] font-semibold transition-colors cursor-pointer"
            >
              <Server className="w-3.5 h-3.5 text-[#64748B]" />
              <span>Cấu hình OGK-Server</span>
            </button>
            <button
              type="button"
              onClick={onLogout}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-[#FFF1F2] hover:bg-[#FFE4E6] border border-[#FECDD3] text-[#BE123C] text-[12.5px] font-semibold transition-colors cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>{isMockMode ? 'Thoát chế độ Mock' : 'Đăng xuất'}</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="min-w-0 space-y-4">
        {parentSyncState === 'loading' && (
          <div className="rounded-xl bg-white border border-[#DFEAEE] px-4 py-3 flex items-center gap-2.5 text-[13px] text-[#475569]">
            <Loader2 className="w-4 h-4 animate-spin text-[#0F766E]" />
            <span>Đang đồng bộ dữ liệu từ OGK-Server...</span>
          </div>
        )}

        {parentSyncState === 'error' && parentSyncError && (
          <div
            role="alert"
            className="rounded-2xl bg-[#FFFBEB] border border-[#FCD34D] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
          >
            <div className="flex items-start gap-2.5 text-[13px] text-[#78350F]">
              <AlertCircle className="w-4 h-4 text-[#D97706] shrink-0 mt-0.5" />
              <span>{parentSyncError}</span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={onRetrySync}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-[#F59E0B]/40 text-[#92400E] text-[12.5px] font-semibold hover:bg-[#FEF3C7] cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Thử tải lại</span>
              </button>
              <button
                type="button"
                onClick={onOpenConnectionConfig}
                className="px-3 py-1.5 rounded-lg bg-[#0F766E] text-white text-[12.5px] font-semibold hover:bg-[#0D9488] cursor-pointer"
              >
                Cấu hình
              </button>
            </div>
          </div>
        )}

        {actionError && (
          <div
            role="alert"
            className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-4 py-3 flex items-center gap-2.5 text-[13px] font-medium text-[#BE123C]"
          >
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{actionError}</span>
          </div>
        )}

        {actionSuccess && (
          <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-4 py-3 flex items-center gap-2.5 text-[13px] font-medium text-[#065F46]">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{actionSuccess}</span>
          </div>
        )}

        {!hasPairedDevice && parentSyncState !== 'loading' ? (
          <section className="bg-white rounded-2xl border border-[#DFEAEE] p-8 sm:p-10 text-center shadow-[0_2px_10px_rgba(16,42,67,0.03)] space-y-4">
            <div className="w-14 h-14 rounded-2xl bg-[#F0FDFA] border border-[#CCFBF1] text-[#0F766E] flex items-center justify-center mx-auto">
              <Laptop className="w-7 h-7" />
            </div>
            <div className="space-y-1.5 max-w-lg mx-auto">
              <h2 className="font-display text-xl sm:text-2xl font-bold text-[#102A43]">
                Chưa có dữ liệu — hãy ghép đôi với máy của trẻ
              </h2>
              <p className="text-[14px] text-[#475569] leading-relaxed">
                Hệ thống không hiển thị dữ liệu mẫu khi chưa kết nối thiết bị thật. Hãy bấm{' '}
                <strong className="font-semibold text-[#102A43]">
                  “Ghép đôi máy trẻ (Mã 8 ký tự)”
                </strong>
                , sau đó nhập mã bên ứng dụng{' '}
                <strong className="font-semibold text-[#102A43]">
                  Máy của Trẻ (OGK-Agent)
                </strong>{' '}
                để bắt đầu đồng bộ dữ liệu thực tế.
              </p>
            </div>
            <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
              <button
                type="button"
                onClick={onOpenPairingModal}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[14px] font-semibold transition-colors cursor-pointer shadow-xs"
              >
                <Laptop className="w-4 h-4" />
                <span>Ghép đôi máy trẻ (Mã 8 ký tự)</span>
              </button>
              <button
                type="button"
                onClick={onRetrySync}
                className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-white hover:bg-[#F8FAFC] border border-[#CBD5E1] text-[#334155] text-[13.5px] font-semibold transition-colors cursor-pointer"
              >
                <RefreshCw className="w-4 h-4" />
                <span>Kiểm tra lại thiết bị</span>
              </button>
            </div>
          </section>
        ) : (
          <>
        {activeTab === 'overview' && (
          <section className="space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
              <div>
                <h2 className="font-display text-2xl font-bold text-[#102A43] tracking-tight">
                  Tổng quan — Bé {deviceInfo.childName}
                </h2>
                <p className="text-[14px] text-[#475569] mt-1 flex flex-wrap items-center gap-1.5">
                  <span>{deviceInfo.childAge} tuổi</span>
                  <span aria-hidden="true">·</span>
                  <span>máy “{deviceInfo.deviceName}”</span>
                  <span aria-hidden="true">·</span>
                  {!isMockMode && deviceInfo.paired === false ? (
                    <span className="inline-flex items-center gap-1.5 font-semibold text-[#B45309]">
                      <span
                        className="w-2 h-2 rounded-full bg-[#F59E0B]"
                        aria-hidden="true"
                      />
                      chưa ghép đôi thiết bị thật
                    </span>
                  ) : (
                    <span
                      className={`inline-flex items-center gap-1.5 font-semibold ${
                        deviceInfo.online ? 'text-[#059669]' : 'text-[#64748B]'
                      }`}
                    >
                      <span
                        className={`w-2 h-2 rounded-full ${
                          deviceInfo.online ? 'bg-[#10B981]' : 'bg-[#94A3B8]'
                        }`}
                        aria-hidden="true"
                      />
                      {deviceInfo.online ? 'đang online' : 'đang offline'}
                    </span>
                  )}
                  <span aria-hidden="true">·</span>
                  <span>
                    {!isMockMode && deviceInfo.paired === false
                      ? 'Bấm “Ghép đôi máy trẻ (Mã 8 ký tự)” để kết nối máy của con.'
                      : 'Phần mềm chạy công khai trên máy của con.'}
                  </span>
                </p>
              </div>
            </div>

            {!isMockMode && deviceInfo.paired === false && (
              <div
                role="status"
                className="rounded-2xl bg-[#FFFBEB] border border-[#FCD34D] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded-xl bg-[#FEF3C7] text-[#B45309] flex items-center justify-center shrink-0 mt-0.5">
                    <Laptop className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-display font-bold text-[14px] text-[#78350F]">
                      Chưa ghép đôi với máy của trẻ
                    </div>
                    <p className="text-[12.5px] text-[#92400E] mt-0.5">
                      Đây mới là hồ sơ mẫu. Hãy tạo mã 8 ký tự và nhập bên ứng dụng Máy của Trẻ (OGK-Agent) để đồng bộ yêu cầu &amp; điều khiển thời gian thực.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={onOpenPairingModal}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13px] font-semibold transition-colors cursor-pointer shrink-0 self-start sm:self-center"
                >
                  <Laptop className="w-3.5 h-3.5" />
                  <span>Ghép đôi máy trẻ (Mã 8 ký tự)</span>
                </button>
              </div>
            )}

            {clockTamperCount > 0 && (
              <div
                role="alert"
                className="rounded-2xl bg-[#FFF1F2] border-2 border-[#FDA4AF] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded-xl bg-[#FFE4E6] text-[#BE123C] flex items-center justify-center shrink-0 mt-0.5">
                    <ShieldAlert className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-display font-bold text-[14.5px] text-[#881337]">
                      Cảnh báo bảo mật: Phát hiện chỉnh đồng hồ hệ thống ({clockTamperCount} lần)
                    </div>
                    <p className="text-[12.5px] text-[#9F1239] mt-0.5">
                      {lastClockTamperMessage ||
                        'Máy trẻ có dấu hiệu thay đổi giờ hệ thống — bộ đếm monotonic giữ nguyên hạn mức đã dùng.'}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onSelectTab('profile')}
                  className="px-3.5 py-2 rounded-xl bg-white border border-[#FDA4AF] text-[#9F1239] text-[12.5px] font-semibold hover:bg-[#FFE4E6]/40 cursor-pointer shrink-0 self-start sm:self-center"
                >
                  Xem nhật ký
                </button>
              </div>
            )}

            {scheduleLocked && (
              <div
                role="status"
                className="rounded-2xl bg-[#FFF1F2] border border-[#FECDD3] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded-xl bg-[#FFE4E6] text-[#BE123C] flex items-center justify-center shrink-0 mt-0.5">
                    <Calendar className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-display font-bold text-[14.5px] text-[#881337]">
                      Máy đang khóa theo Lịch tuần 7×48 (ngoài khung giờ cho phép)
                    </div>
                    <p className="text-[12.5px] text-[#9F1239] mt-0.5">
                      Ô 30 phút hiện tại đang đặt trạng thái Chặn nên Agent đã khóa máy trong vòng 5 giây.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onSelectTab('apps')}
                  className="px-3.5 py-2 rounded-xl bg-white border border-[#FDA4AF] text-[#9F1239] text-[12.5px] font-semibold hover:bg-[#FFE4E6]/40 cursor-pointer shrink-0 self-start sm:self-center"
                >
                  Chỉnh lịch 7×48
                </button>
              </div>
            )}

            {graceRemainingSeconds > 0 && (
              <div
                role="status"
                className="rounded-2xl bg-[#FFFBEB] border-2 border-[#F59E0B] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded-xl bg-[#FEF3C7] text-[#B45309] flex items-center justify-center shrink-0 mt-0.5">
                    <Clock className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-display font-bold text-[14.5px] text-[#78350F]">
                      Đang trong 60 giây ân hạn lưu bài — còn {graceRemainingSeconds} giây
                    </div>
                    <p className="text-[12.5px] text-[#92400E] mt-0.5">
                      Máy con đã nhận cảnh báo 10/5/1 phút và đang có {graceRemainingSeconds}s để lưu bài trước khi khóa cứng.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={pendingActionKey === 'remote-add_minutes_15'}
                  onClick={() => handleRemoteClick('add_minutes_15')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#0284C7] hover:bg-[#0369A1] text-white text-[13px] font-semibold transition-colors cursor-pointer shrink-0 self-start sm:self-center disabled:opacity-60"
                >
                  {pendingActionKey === 'remote-add_minutes_15' ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <PlusCircle className="w-3.5 h-3.5" />
                  )}
                  <span>+15 phút khẩn</span>
                </button>
              </div>
            )}

            {isIdlePaused && (
              <div
                role="status"
                className="rounded-2xl bg-[#EFF6FF] border border-[#BFDBFE] px-4 py-3 flex items-center gap-3 text-[13px] text-[#1E3A8A]"
              >
                <PauseCircle className="w-4 h-4 text-[#0284C7] shrink-0" />
                <span>
                  <strong className="font-semibold">Tạm dừng đếm thời gian thực:</strong> Máy của con không có thao tác quá 5 phút nên đồng hồ quota không bị trừ oan.
                </span>
              </div>
            )}

            {quotaLocked && (
              <div
                role="status"
                className="rounded-2xl bg-[#FFF1F2] border border-[#FECDD3] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded-xl bg-[#FFE4E6] text-[#BE123C] flex items-center justify-center shrink-0 mt-0.5">
                    <Lock className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-display font-bold text-[14.5px] text-[#881337]">
                      Máy Bé {displayChildName} đã tự động khóa do hết hạn mức ({formatDuration(dailyLimitMinutes)})
                    </div>
                    <p className="text-[12.5px] text-[#9F1239] mt-0.5">
                      Bộ đếm đã khóa đúng hạn khi dùng hết {formatDuration(usedMinutesToday)}. Phụ huynh có thể mở khóa từ xa hoặc nới hạn mức hôm nay.
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0 self-start sm:self-center">
                  <button
                    type="button"
                    disabled={pendingActionKey === 'remote-add_minutes_15'}
                    onClick={() => handleRemoteClick('add_minutes_15')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#0284C7] hover:bg-[#0369A1] text-white text-[13px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                  >
                    {pendingActionKey === 'remote-add_minutes_15' ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <PlusCircle className="w-3.5 h-3.5" />
                    )}
                    <span>+15 phút khẩn</span>
                  </button>
                  <button
                    type="button"
                    disabled={pendingActionKey === 'remote-unlock'}
                    onClick={() => handleRemoteClick('unlock')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#059669] hover:bg-[#047857] text-white text-[13px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                  >
                    <Unlock className="w-3.5 h-3.5" />
                    <span>Mở khóa máy ngay</span>
                  </button>
                </div>
              </div>
            )}

            {limitPausedToday && !lockedByParent && (
              <div
                role="status"
                className="rounded-2xl bg-[#FFFBEB] border border-[#FCD34D] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded-xl bg-[#FEF3C7] text-[#B45309] flex items-center justify-center shrink-0 mt-0.5">
                    <PauseCircle className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="font-display font-bold text-[14.5px] text-[#78350F]">
                      Giới hạn thời gian hôm nay đang tạm dừng
                    </div>
                    <p className="text-[12.5px] text-[#92400E] mt-0.5">
                      Đã dùng {formatDuration(usedMinutesToday)} / {formatDuration(dailyLimitMinutes)}. Bấm “Bật giới hạn hôm nay” để đếm ngược và áp dụng lại hạn mức.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={pendingActionKey === 'remote-resume_today'}
                  onClick={() => handleRemoteClick('resume_today')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13px] font-semibold transition-colors cursor-pointer shrink-0 self-start sm:self-center disabled:opacity-60"
                >
                  {pendingActionKey === 'remote-resume_today' ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Clock className="w-3.5 h-3.5" />
                  )}
                  <span>Bật giới hạn hôm nay</span>
                </button>
              </div>
            )}

            {/* 3 KPI Summary Cards with Distinct Domain Accents */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {/* Card 1: Total Screen Time */}
              <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)] flex flex-col justify-between">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold text-[#475569]">
                    Thời gian dùng máy hôm nay
                  </span>
                  <span className="w-8 h-8 rounded-xl bg-[#CCFBF1] text-[#0F766E] flex items-center justify-center shrink-0">
                    <Clock className="w-4 h-4" />
                  </span>
                </div>
                <div className="mt-3 flex items-baseline gap-1.5">
                  <span className="font-display text-[32px] font-extrabold text-[#102A43] leading-none tabular-nums">
                    {formatDuration(usedMinutesToday)}
                  </span>
                  <span className="text-[14.5px] font-medium text-[#64748B] tabular-nums">
                    / {limitPausedToday ? 'Không giới hạn' : formatDuration(dailyLimitMinutes)}
                  </span>
                </div>
                <div className="mt-4 space-y-1.5">
                  <div className="h-2.5 w-full rounded-full bg-[#E2E8F0] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-[#0F766E] to-[#14B8A6] transition-all duration-300"
                      style={{ width: `${limitPausedToday ? 35 : usedPercent}%` }}
                    />
                  </div>
                  <div className="flex justify-between text-[11.5px] text-[#64748B] tabular-nums">
                    <span>
                      {quotaLocked
                        ? 'Đã khóa đúng hạn'
                        : limitPausedToday
                        ? 'Đang tạm dừng'
                        : `Đã dùng ${usedPercent}%`}
                    </span>
                    <span>
                      T2–T6 {weekdayLimitMinutes}p · T7–CN {weekendLimitMinutes}p
                    </span>
                  </div>
                </div>
              </div>

              {/* Card 2: Entertainment Remaining */}
              <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)] flex flex-col justify-between">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold text-[#475569]">
                    Giải trí còn lại hôm nay
                  </span>
                  <span className="w-8 h-8 rounded-xl bg-[#FEF3C7] text-[#D97706] flex items-center justify-center shrink-0">
                    <Gamepad2 className="w-4 h-4" />
                  </span>
                </div>
                <div className="mt-3 flex items-baseline gap-1.5">
                  <span className="font-display text-[32px] font-extrabold text-[#B45309] leading-none tabular-nums">
                    {entertainmentRemaining}p
                  </span>
                  <span className="text-[14.5px] font-medium text-[#64748B] tabular-nums">
                    / {entertainmentTotal}p
                  </span>
                </div>
                <div className="mt-4 space-y-1.5">
                  <div className="h-2.5 w-full rounded-full bg-[#FEF3C7]/70 overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-[#F59E0B] to-[#D97706] transition-all duration-300"
                      style={{ width: `${entertainmentUsedPercent}%` }}
                    />
                  </div>
                  <div className="flex justify-between text-[11.5px] text-[#64748B]">
                    <span>Video &amp; Giải trí</span>
                    <span className="text-[#B45309] font-medium">
                      {entertainmentRemaining <= 20
                        ? 'Sắp hết hạn mức'
                        : 'Đang còn hạn mức'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Card 3: Pending Requests */}
              <div className="bg-gradient-to-br from-[#FFFFFF] to-[#FFFBEB] rounded-2xl border border-[#FDE68A] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)] flex flex-col justify-between">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold text-[#78350F]">
                    Yêu cầu đang chờ duyệt
                  </span>
                  <span className="w-8 h-8 rounded-xl bg-[#FFEDD5] text-[#EA580C] flex items-center justify-center shrink-0">
                    <Hand className="w-4 h-4" />
                  </span>
                </div>
                <div className="mt-3 flex items-baseline gap-2">
                  <span className="font-display text-[32px] font-extrabold text-[#102A43] leading-none tabular-nums">
                    {pendingCount}
                  </span>
                  <span className="text-[13px] text-[#92400E] font-medium">
                    {pendingCount > 0
                      ? `lời nhắn mới từ Bé ${displayChildName}`
                      : 'chưa có yêu cầu chờ duyệt'}
                  </span>
                </div>
                <div className="mt-4">
                  <button
                    type="button"
                    onClick={() => onSelectTab('requests')}
                    className="w-full inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#102A43] hover:bg-[#1E3A5F] text-[13px] font-semibold text-white transition-colors cursor-pointer"
                  >
                    <span>Xem yêu cầu</span>
                    <span aria-hidden="true">→</span>
                  </button>
                </div>
              </div>
            </div>

            {/* Bottom 2-Column Split */}
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
              {/* Weekly Chart with Dynamic Threshold Line */}
              <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase">
                    Thời gian dùng máy trong tuần
                  </h3>
                  <div className="flex items-center gap-3 text-[11.5px] text-[#64748B]">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-xs bg-[#0D9488]" />
                      Trong mức {formatDuration(dailyLimitMinutes)}
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-xs bg-[#F59E0B]" />
                      Cuối tuần / vượt
                    </span>
                  </div>
                </div>

                {(() => {
                  const chartMaxMinutes = Math.max(
                    160,
                    dailyLimitMinutes,
                    ...weeklyUsage.map((d) => d.minutes)
                  );
                  const lineBottomPx = Math.min(
                    185,
                    Math.max(
                      28,
                      Math.round((dailyLimitMinutes / chartMaxMinutes) * 165) + 26
                    )
                  );
                  return (
                    <div className="relative mt-6 h-56 flex items-end justify-between gap-3 px-2 pt-6">
                      {/* Dashed Dynamic Limit Reference Line */}
                      <div
                        className="pointer-events-none absolute left-2 right-2 border-t border-dashed border-[#94A3B8]/60 flex justify-end"
                        style={{ bottom: `${lineBottomPx}px` }}
                      >
                        <span className="text-[10.5px] font-semibold text-[#64748B] bg-white px-1.5 -mt-2.5 tabular-nums">
                          Ngưỡng {formatDuration(dailyLimitMinutes)} ({dailyLimitMinutes}p)
                        </span>
                      </div>

                      {weeklyUsage.map((item) => {
                        const heightPct = Math.max(
                          4,
                          Math.round((item.minutes / chartMaxMinutes) * 100)
                        );
                        return (
                          <div
                            key={item.day}
                            className="group flex-1 flex flex-col items-center h-full justify-end gap-2 relative z-10"
                          >
                            <span className="text-[12px] font-semibold text-[#475569] group-hover:text-[#102A43] tabular-nums transition-colors">
                              {item.minutes}p
                            </span>
                            <div className="w-full max-w-[38px] flex-1 flex items-end">
                              <div
                                className={`w-full rounded-t-xl transition-all duration-300 group-hover:brightness-105 ${
                                  item.overLimit
                                    ? 'bg-gradient-to-b from-[#FBBF24] to-[#D97706]'
                                    : 'bg-gradient-to-b from-[#14B8A6] to-[#0F766E]'
                                }`}
                                style={{ height: `${heightPct}%` }}
                                title={`${item.day}: ${item.minutes} phút`}
                              />
                            </div>
                            <span className="text-[12.5px] font-semibold text-[#64748B]">
                              {item.day}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  );
                })()}
              </div>

              {/* Allowed Schedule Today */}
              <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
                <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase mb-4">
                  Khung giờ được phép hôm nay
                </h3>

                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-3 p-3.5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] hover:border-[#99F6E4] transition-colors">
                    <div className="flex items-center gap-3 min-w-0">
                      <AppIconTile type="math" size="sm" />
                      <div className="min-w-0">
                        <div className="font-semibold text-[14px] text-[#102A43] truncate">
                          Học tập
                        </div>
                        <div className="text-[12.5px] text-[#64748B] truncate">
                          {mathApp?.scheduleText || 'Cả ngày 06:00–21:00'}
                        </div>
                      </div>
                    </div>
                    <span className="px-3 py-1 rounded-full bg-[#D1FAE5] text-[#065F46] text-[12px] font-semibold whitespace-nowrap shrink-0">
                      {mathApp?.enabled ? 'Đang mở' : 'Đang tắt'}
                    </span>
                  </div>

                  <div className="flex items-center justify-between gap-3 p-3.5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] hover:border-[#FDE68A] transition-colors">
                    <div className="flex items-center gap-3 min-w-0">
                      <AppIconTile type="video" size="sm" />
                      <div className="min-w-0">
                        <div className="font-semibold text-[14px] text-[#102A43] truncate">
                          Giải trí
                        </div>
                        <div className="text-[12.5px] text-[#64748B] truncate">
                          Tối đa 60 phút/ngày
                        </div>
                      </div>
                    </div>
                    <span className="px-3 py-1 rounded-full bg-[#FEF3C7] text-[#B45309] text-[12px] font-semibold whitespace-nowrap shrink-0 tabular-nums">
                      Còn {entertainmentRemaining}p
                    </span>
                  </div>

                  <div className="flex items-center justify-between gap-3 p-3.5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] hover:border-[#C7D2FE] transition-colors">
                    <div className="flex items-center gap-3 min-w-0">
                      <AppIconTile type="game" size="sm" />
                      <div className="min-w-0">
                        <div className="font-semibold text-[14px] text-[#102A43] truncate">
                          Game
                        </div>
                        <div className="text-[12.5px] text-[#64748B] truncate">
                          Mở lại T7 lúc 19:00
                        </div>
                      </div>
                    </div>
                    <span className="px-3 py-1 rounded-full bg-[#E2E8F0] text-[#475569] text-[12px] font-semibold whitespace-nowrap shrink-0">
                      {gameApp?.enabled ? 'Đang đóng' : 'Đã khóa'}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </section>
        )}

        {activeTab === 'apps' && (
          <section className="space-y-4">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
              <div>
                <h2 className="font-display text-2xl font-bold text-[#102A43] tracking-tight">
                  Ứng dụng &amp; Khung giờ
                </h2>
                <p className="text-[14px] text-[#475569] mt-1 max-w-2xl leading-relaxed">
                  Tự động quét ứng dụng đã cài đặt trên máy trẻ (bao gồm cả Notepad để kiểm thử, bỏ qua các công cụ hệ điều hành khác), gắn mác theo 4 nhóm chính{' '}
                  <strong className="font-semibold text-[#102A43]">
                    Học tập, Trình duyệt, Giải trí, Game
                  </strong>{' '}
                  và tự gắn mác <strong className="font-semibold text-[#102A43]">Khác</strong> (mở chặn mặc định) cho các ứng dụng còn lại. Phụ huynh có thể đổi nhóm của từng ứng dụng cho phù hợp.
                </p>
              </div>

              {/* Interactive Category Filter + Rescan Real Machine */}
              <div className="flex flex-wrap items-center gap-2 self-start">
                {onRescanApps && (
                  <button
                    type="button"
                    onClick={() => void onRescanApps()}
                    disabled={pendingActionKey === 'rescan-apps'}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#F0FDFA] hover:bg-[#CCFBF1]/70 border border-[#99F6E4] text-[#0F766E] text-[12.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                  >
                    {pendingActionKey === 'rescan-apps' ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <RefreshCw className="w-3.5 h-3.5" />
                    )}
                    <span>Quét lại ứng dụng trên máy trẻ</span>
                  </button>
                )}
                <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-xl bg-white border border-[#DFEAEE]">
                  {['Tất cả', 'Học tập', 'Trình duyệt', 'Giải trí', 'Game', 'Khác'].map(
                    (cat) => (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => setAppFilter(cat)}
                        className={`px-3 py-1.5 rounded-lg text-[12.5px] font-semibold transition-colors cursor-pointer whitespace-nowrap ${
                          appFilter === cat
                            ? 'bg-[#0F766E] text-white'
                            : 'text-[#475569] hover:text-[#102A43] hover:bg-[#F1F6F9]'
                        }`}
                      >
                        {cat}
                      </button>
                    )
                  )}
                </div>
              </div>
            </div>

            <div className="bg-white rounded-2xl border border-[#DFEAEE] divide-y divide-[#EEF3F6] shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
              {filteredApps.map((app) => {
                const badgeStyle =
                  app.category === 'Học tập'
                    ? 'bg-[#D1FAE5] text-[#065F46]'
                    : app.category === 'Trình duyệt'
                    ? 'bg-[#E0F2FE] text-[#0369A1]'
                    : app.category === 'Giải trí'
                    ? 'bg-[#FEF3C7] text-[#B45309]'
                    : app.category === 'Game'
                    ? 'bg-[#E0E7FF] text-[#4338CA]'
                    : 'bg-[#F1F5F9] text-[#475569]';

                return (
                  <div
                    key={app.id}
                    className="p-4 sm:px-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-[#FAFDFE] transition-colors"
                  >
                    <div className="flex items-start gap-3.5 min-w-0">
                      <AppIconTile type={app.iconType} />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-[15px] text-[#102A43] truncate">
                            {app.name}
                          </span>
                          {app.runningNow && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-[#ECFDF5] border border-[#A7F3D0] text-[11px] font-semibold text-[#047857]">
                              <span className="w-1.5 h-1.5 rounded-full bg-[#10B981] animate-pulse" />
                              Đang chạy
                            </span>
                          )}
                          {app.source === 'os_discovery' && (
                            <span className="inline-flex items-center px-2 py-0.5 rounded-md bg-[#F0FDFA] border border-[#99F6E4] text-[11px] font-semibold text-[#0F766E]">
                              Lấy từ máy trẻ
                            </span>
                          )}
                          {app.source === 'seed' && (
                            <span className="inline-flex items-center px-2 py-0.5 rounded-md bg-[#FFFBEB] border border-[#FDE68A] text-[11px] font-semibold text-[#B45309]">
                              Chờ Agent đồng bộ máy thật
                            </span>
                          )}
                        </div>
                        <div className="text-[12.5px] text-[#64748B] mt-0.5 font-mono-num break-all">
                          {app.executablePaths?.[0] || app.verification}
                        </div>
                        {((app.executableNames && app.executableNames.length > 0) ||
                          (app.sha256Hashes && app.sha256Hashes.length > 0)) && (
                          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                            {(app.executableNames ?? []).map((exe) => (
                              <span
                                key={`${app.id}-exe-${exe}`}
                                className="inline-flex items-center px-2 py-0.5 rounded-md bg-[#F1F5F9] border border-[#DCE5EB] text-[11px] font-mono-num text-[#334155]"
                              >
                                {exe}
                              </span>
                            ))}
                            {(app.sha256Hashes ?? []).map((h) => (
                              <span
                                key={`${app.id}-sha-${h}`}
                                title={h}
                                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-[#EEF2FF] border border-[#C7D2FE] text-[11px] font-mono-num text-[#3730A3]"
                              >
                                <Fingerprint className="w-3 h-3 shrink-0" />
                                <span>
                                  SHA-256: {h.slice(0, 8)}…{h.slice(-6)}
                                </span>
                              </span>
                            ))}
                          </div>
                        )}
                        {!app.enabled && (
                          <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-[#9F1239] bg-[#FFF1F2] border border-[#FECDD3] rounded-lg px-2.5 py-1">
                            <span>
                              <strong className="font-semibold">Lý do:</strong>{' '}
                              {app.blockReason || getDefaultAppBlockReason(app)}
                            </span>
                            {app.blockDurationLabel && (
                              <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-white/80 text-[#92400E] font-semibold">
                                ⏱ {app.blockDurationLabel}
                              </span>
                            )}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between sm:justify-end gap-3 shrink-0">
                      <select
                        aria-label={`Chọn nhóm cho ${app.name}`}
                        value={app.category}
                        disabled={pendingActionKey === `app-${app.id}`}
                        onChange={(e) => {
                          const nextCategory = e.target.value as AppCategory;
                          if (nextCategory !== app.category) {
                            void onToggleApp(app.id, {
                              enabled: app.enabled,
                              category: nextCategory,
                            });
                          }
                        }}
                        className={`px-3 py-1 rounded-full text-[12px] font-semibold cursor-pointer border border-black/10 focus:outline-none focus:ring-2 focus:ring-[#0F766E]/30 disabled:opacity-60 ${badgeStyle}`}
                      >
                        {(['Học tập', 'Trình duyệt', 'Giải trí', 'Game', 'Khác'] as AppCategory[]).map(
                          (catOpt) => (
                            <option
                              key={catOpt}
                              value={catOpt}
                              className="bg-white text-[#102A43]"
                            >
                              {catOpt}
                            </option>
                          )
                        )}
                      </select>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[13px] text-[#475569] whitespace-nowrap text-right">
                          {app.enabled
                            ? app.scheduleText
                            : app.blockDurationLabel || 'Đang tắt quyền mở'}
                        </span>
                        <button
                          type="button"
                          onClick={() => openFingerprintModal(app)}
                          disabled={pendingActionKey === `app-${app.id}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[12px] font-semibold text-[#334155] transition-colors cursor-pointer disabled:opacity-60"
                        >
                          <Fingerprint className="w-3 h-3 text-[#4338CA]" />
                          <span>SHA-256 / .exe</span>
                        </button>
                        {!app.enabled && (
                          <button
                            type="button"
                            onClick={() => openAppBlockModal(app)}
                            disabled={pendingActionKey === `app-${app.id}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[12px] font-semibold text-[#102A43] transition-colors cursor-pointer disabled:opacity-60"
                          >
                            <Pencil className="w-3 h-3" />
                            <span>Sửa lý do / giờ</span>
                          </button>
                        )}
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={app.enabled}
                        aria-label={`Bật hoặc tắt ${app.name}`}
                        disabled={pendingActionKey === `app-${app.id}`}
                        onClick={() => handleAppSwitchClick(app)}
                        className={`relative w-12 h-7 rounded-full transition-colors cursor-pointer shrink-0 disabled:opacity-60 ${
                          app.enabled ? 'bg-[#0D9488]' : 'bg-[#CBD5E1]'
                        }`}
                      >
                        <span
                          className={`absolute top-1 left-1 w-5 h-5 rounded-full bg-white shadow-xs transition-transform ${
                            app.enabled ? 'translate-x-5' : 'translate-x-0'
                          }`}
                        />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="rounded-xl bg-[#EFF6FF] border border-[#BFDBFE] px-4 py-3 flex items-center gap-3 text-[13.5px] text-[#1E3A8A]">
              <span className="w-6 h-6 rounded-lg bg-[#0284C7] text-white flex items-center justify-center shrink-0">
                <Info className="w-4 h-4" />
              </span>
              <span>
                Đây là kiểm soát{' '}
                <strong className="font-semibold">
                  quyền chạy chương trình và thời lượng
                </strong>{' '}
                — không phải theo dõi thao tác bên trong app.
              </span>
            </div>

            <div className="rounded-2xl bg-[#ECFDF5] border border-[#A7F3D0] p-4 flex items-start gap-3 text-[13px] text-[#065F46]">
              <span className="w-8 h-8 rounded-xl bg-[#059669] text-white flex items-center justify-center shrink-0 mt-0.5">
                <PhoneCall className="w-4 h-4" />
              </span>
              <div className="space-y-1">
                <div className="font-display font-bold text-[14px] text-[#064E3B]">
                  Ngoại lệ an toàn khi kiểm soát chương trình chạy (Không bao giờ chặn)
                </div>
                <p className="leading-relaxed">
                  Hệ thống luôn miễn trừ các tiến trình cốt lõi của hệ điều hành,{' '}
                  <strong className="font-semibold">
                    cuộc gọi khẩn cấp của hệ điều hành
                  </strong>
                  , công cụ truy cập{' '}
                  <strong className="font-semibold">
                    cổng thông tin trường học (*.edu.vn)
                  </strong>
                  ,{' '}
                  <strong className="font-semibold">
                    Tổng đài quốc gia bảo vệ trẻ em 111
                  </strong>{' '}
                  và{' '}
                  <strong className="font-semibold">
                    dịch vụ cứu hộ khẩn cấp (112, 113, 114, 115)
                  </strong>
                  .
                </p>
              </div>
            </div>

            {/* Card: Ngân sách theo nhóm ứng dụng (độc lập từng bộ đếm) */}
            <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 space-y-4 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="font-display font-bold text-[15.5px] text-[#102A43]">
                    Ngân sách theo nhóm ứng dụng (bộ đếm độc lập)
                  </h3>
                  <p className="text-[12.5px] text-[#64748B]">
                    Ví dụ: Học tập không giới hạn, Game 45 phút/ngày — khi Game hết giờ chỉ nhóm Game bị khóa, Học tập vẫn đếm &amp; hoạt động bình thường.
                  </p>
                </div>
                {activeCategory && (
                  <span className="px-2.5 py-1 rounded-lg bg-[#F0FDFA] border border-[#99F6E4] text-[#0F766E] text-[12px] font-semibold">
                    Đang mở: {activeCategory}
                  </span>
                )}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                {(['Học tập', 'Trình duyệt', 'Giải trí', 'Game', 'Khác'] as AppCategory[]).map(
                  (cat) => {
                    const liveRule = categoryBudgets.find(
                      (b) => b.category === cat
                    );
                    const draft = draftBudgets[cat];
                    const usedSec = liveRule?.usedSecondsToday ?? 0;
                    const usedMin = liveRule?.usedMinutesToday ?? 0;
                    const limitMin = draft.unlimited
                      ? null
                      : Number.parseInt(draft.minutes, 10) || 45;
                    const pct =
                      limitMin && limitMin > 0
                        ? Math.min(100, Math.round((usedSec / (limitMin * 60)) * 100))
                        : 0;

                    return (
                      <div
                        key={`budget-${cat}`}
                        className={`rounded-xl border p-4 space-y-2.5 ${
                          liveRule?.locked
                            ? 'border-[#FDA4AF] bg-[#FFF1F2]/60'
                            : 'border-[#E2E8F0] bg-[#F8FAFC]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-display font-bold text-[14.5px] text-[#102A43]">
                            {cat}
                          </span>
                          <span
                            className={`px-2.5 py-0.5 rounded-full text-[11.5px] font-bold tabular-nums ${
                              liveRule?.locked
                                ? 'bg-[#FFE4E6] text-[#BE123C]'
                                : draft.unlimited
                                ? 'bg-[#D1FAE5] text-[#065F46]'
                                : 'bg-white border border-[#CBD5E1] text-[#334155]'
                            }`}
                          >
                            {liveRule?.locked
                              ? 'Đã hết ngân sách'
                              : draft.unlimited
                              ? `Đã dùng ${usedMin}p · Không giới hạn`
                              : `Đã dùng ${usedMin}p (${usedSec}s) / ${limitMin}p`}
                          </span>
                        </div>

                        {!draft.unlimited && (
                          <div className="h-2 w-full rounded-full bg-[#E2E8F0] overflow-hidden">
                            <div
                              className={`h-full rounded-full transition-all ${
                                liveRule?.locked
                                  ? 'bg-[#E11D48]'
                                  : 'bg-[#0F766E]'
                              }`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        )}

                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                          <label className="inline-flex items-center gap-2 text-[12.5px] font-medium text-[#334155] cursor-pointer">
                            <input
                              type="checkbox"
                              checked={draft.unlimited}
                              onChange={(e) => {
                                setBudgetsDirty(true);
                                setDraftBudgets((prev) => ({
                                  ...prev,
                                  [cat]: {
                                    ...prev[cat],
                                    unlimited: e.target.checked,
                                  },
                                }));
                              }}
                              className="rounded border-[#CBD5E1] text-[#0F766E] focus:ring-[#0F766E]"
                            />
                            <span>Không giới hạn</span>
                          </label>

                          {!draft.unlimited && (
                            <div className="flex items-center gap-1.5">
                              <input
                                type="number"
                                min={1}
                                max={720}
                                value={draft.minutes}
                                aria-label={`Hạn mức phút cho nhóm ${cat}`}
                                onChange={(e) => {
                                  setBudgetsDirty(true);
                                  setDraftBudgets((prev) => ({
                                    ...prev,
                                    [cat]: {
                                      ...prev[cat],
                                      minutes: e.target.value,
                                    },
                                  }));
                                }}
                                className="w-20 rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-1 text-[13px] font-bold text-[#102A43] tabular-nums focus:outline-none focus:border-[#0F766E]"
                              />
                              <span className="text-[12px] text-[#64748B]">
                                phút/ngày
                              </span>
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  }
                )}
              </div>

              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={pendingActionKey === 'category-budgets'}
                  onClick={async () => {
                    const payload: CategoryBudgetInput[] = (
                      ['Học tập', 'Trình duyệt', 'Giải trí', 'Game', 'Khác'] as AppCategory[]
                    ).map((cat) => {
                      const d = draftBudgets[cat];
                      const parsed = Number.parseInt(d.minutes, 10);
                      return {
                        category: cat,
                        dailyLimitMinutes: d.unlimited
                          ? null
                          : Number.isInteger(parsed) && parsed >= 1 && parsed <= 720
                          ? parsed
                          : 45,
                      };
                    });
                    const ok = await onUpdateCategoryBudgets(payload);
                    if (ok !== false) setBudgetsDirty(false);
                  }}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                >
                  {pendingActionKey === 'category-budgets' && (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  )}
                  <span>Lưu ngân sách theo nhóm</span>
                </button>
              </div>
            </div>

            {/* Card: Ma trận lịch tuần 7×48 (bước 30 phút) */}
            {(() => {
              void scheduleClockTick;
              const now = new Date();
              const jsDay = now.getDay();
              const currentDayIdx = jsDay === 0 ? 6 : jsDay - 1;
              const currentSlotIdx =
                now.getHours() * 2 + (now.getMinutes() >= 30 ? 1 : 0);
              const dayLabels = ['T2', 'T3', 'T4', 'T5', 'T6', 'T7', 'CN'];
              const currentSlotHour = String(Math.floor(currentSlotIdx / 2)).padStart(2, '0');
              const currentSlotMin = currentSlotIdx % 2 === 0 ? '00' : '30';
              const currentSlotAllowed = Boolean(
                draftScheduleMatrix[currentDayIdx]?.[currentSlotIdx] ?? true
              );

              const applyPresetDaytime = () => {
                setScheduleDirty(true);
                setDraftScheduleMatrix(
                  Array.from({ length: 7 }, () =>
                    Array.from(
                      { length: 48 },
                      (_, slot) => slot >= 14 && slot < 43
                    )
                  )
                );
              };

              const applyPresetAllAllowed = () => {
                setScheduleDirty(true);
                setDraftScheduleMatrix(createDefaultScheduleMatrix(true));
              };

              const toggleCurrentSlotImmediate = async (allowed: boolean) => {
                const freshNow = new Date();
                const freshJsDay = freshNow.getDay();
                const freshDayIdx = freshJsDay === 0 ? 6 : freshJsDay - 1;
                const freshSlotIdx =
                  freshNow.getHours() * 2 + (freshNow.getMinutes() >= 30 ? 1 : 0);
                const next = draftScheduleMatrix.map((row) => [...row]);
                next[freshDayIdx][freshSlotIdx] = allowed;
                setDraftScheduleMatrix(next);
                setScheduleDirty(false);
                await onUpdateScheduleMatrix(
                  next,
                  allowed
                    ? 'Mở lại khung giờ 30 phút hiện tại trên lịch tuần 7×48'
                    : 'Khóa khung giờ 30 phút hiện tại trên lịch tuần 7×48'
                );
              };

              return (
                <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 space-y-4 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <h3 className="font-display font-bold text-[15.5px] text-[#102A43]">
                        Ma trận lịch tuần cho phép / khóa (7 ngày × 48 ô · bước 30 phút)
                      </h3>
                      <p className="text-[12.5px] text-[#64748B]">
                        Ô xanh = cho phép dùng máy, ô đỏ = ngoài khung giờ cho phép (Agent khóa máy trong vòng 5 giây). Bấm vào từng ô 30 phút để bật/tắt.
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11.5px] font-semibold">
                      <span className="inline-flex items-center gap-1 text-[#065F46]">
                        <span className="w-3 h-3 rounded-xs bg-[#14B8A6]" />
                        Cho phép
                      </span>
                      <span className="inline-flex items-center gap-1 text-[#9F1239]">
                        <span className="w-3 h-3 rounded-xs bg-[#FB7185]" />
                        Khóa
                      </span>
                      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-[#FEF9C3] border border-[#FACC15] text-[#854D0E]">
                        <span
                          className={`w-3.5 h-3.5 rounded-xs flex items-center justify-center ring-2 ${
                            currentSlotAllowed
                              ? 'bg-[#FACC15] ring-[#0F766E]'
                              : 'bg-[#BE123C] ring-[#FACC15]'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              currentSlotAllowed ? 'bg-[#065F46]' : 'bg-[#FEF08A]'
                            }`}
                          />
                        </span>
                        Ô hiện tại ({dayLabels[currentDayIdx]} {currentSlotHour}:{currentSlotMin} ·{' '}
                        {currentSlotAllowed ? 'Đang mở' : 'Đang khóa'})
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={applyPresetAllAllowed}
                      className="px-3 py-1.5 rounded-lg bg-[#F8FAFC] hover:bg-[#F0FDFA] border border-[#CBD5E1] text-[12px] font-semibold text-[#102A43] cursor-pointer"
                    >
                      Cho phép cả tuần (24/7)
                    </button>
                    <button
                      type="button"
                      onClick={applyPresetDaytime}
                      className="px-3 py-1.5 rounded-lg bg-[#F8FAFC] hover:bg-[#F0FDFA] border border-[#CBD5E1] text-[12px] font-semibold text-[#102A43] cursor-pointer"
                    >
                      Ban ngày (07:00–21:30)
                    </button>
                    <button
                      type="button"
                      disabled={pendingActionKey === 'schedule-matrix'}
                      onClick={() => toggleCurrentSlotImmediate(false)}
                      className="px-3 py-1.5 rounded-lg bg-[#FFF1F2] hover:bg-[#FFE4E6] border border-[#FDA4AF] text-[12px] font-semibold text-[#BE123C] cursor-pointer disabled:opacity-60"
                    >
                      Khóa khung hiện tại ngay (Test ≤5s)
                    </button>
                    <button
                      type="button"
                      disabled={pendingActionKey === 'schedule-matrix'}
                      onClick={() => toggleCurrentSlotImmediate(true)}
                      className="px-3 py-1.5 rounded-lg bg-[#ECFDF5] hover:bg-[#D1FAE5] border border-[#A7F3D0] text-[12px] font-semibold text-[#065F46] cursor-pointer disabled:opacity-60"
                    >
                      Mở lại khung hiện tại
                    </button>
                  </div>

                  <div className="overflow-x-auto pb-1">
                    <div className="min-w-[740px] space-y-1">
                      <div className="grid grid-cols-[36px_repeat(48,minmax(0,1fr))] gap-[2px] text-[10px] text-[#64748B] font-mono-num">
                        <span />
                        {Array.from({ length: 48 }, (_, slot) => (
                          <span
                            key={`hdr-${slot}`}
                            className={`text-center ${
                              slot === currentSlotIdx
                                ? 'font-bold text-[#B45309]'
                                : ''
                            }`}
                          >
                            {slot % 4 === 0 ? String(slot / 2).padStart(2, '0') : ''}
                          </span>
                        ))}
                      </div>
                      {dayLabels.map((dayName, dIdx) => (
                        <div
                          key={dayName}
                          className="grid grid-cols-[36px_repeat(48,minmax(0,1fr))] gap-[2px] items-center"
                        >
                          <span
                            className={`text-[11.5px] font-bold ${
                              dIdx === currentDayIdx
                                ? 'text-[#B45309] bg-[#FEF3C7] rounded px-1 py-0.5 text-center'
                                : 'text-[#102A43]'
                            }`}
                          >
                            {dayName}
                          </span>
                          {(draftScheduleMatrix[dIdx] ?? []).map((allowed, sIdx) => {
                            const h = Math.floor(sIdx / 2);
                            const m = sIdx % 2 === 0 ? '00' : '30';
                            const isNowCell =
                              dIdx === currentDayIdx && sIdx === currentSlotIdx;
                            return (
                              <button
                                key={`${dIdx}-${sIdx}`}
                                type="button"
                                title={`${dayName} ${String(h).padStart(2, '0')}:${m} — ${
                                  allowed ? 'Cho phép' : 'Khóa'
                                }${isNowCell ? ' (Ô hiện tại)' : ''}`}
                                aria-label={`${dayName} ${String(h).padStart(2, '0')}:${m} ${
                                  allowed ? 'Cho phép' : 'Khóa'
                                }${isNowCell ? ' Ô hiện tại' : ''}`}
                                onClick={() => {
                                  setScheduleDirty(true);
                                  setDraftScheduleMatrix((prev) =>
                                    prev.map((row, r) =>
                                      r === dIdx
                                        ? row.map((v, c) =>
                                            c === sIdx ? !v : v
                                          )
                                        : row
                                    )
                                  );
                                }}
                                className={`h-5 rounded-[3px] transition-colors cursor-pointer flex items-center justify-center ${
                                  isNowCell
                                    ? allowed
                                      ? 'bg-[#FACC15] hover:bg-[#EAB308] ring-2 ring-[#0F766E] ring-offset-1 scale-110 z-20 relative shadow-sm'
                                      : 'bg-[#BE123C] hover:bg-[#9F1239] ring-2 ring-[#FACC15] ring-offset-1 scale-110 z-20 relative shadow-sm'
                                    : allowed
                                    ? 'bg-[#14B8A6] hover:bg-[#0D9488]'
                                    : 'bg-[#FB7185] hover:bg-[#E11D48]'
                                }`}
                              >
                                {isNowCell && (
                                  <span
                                    className={`w-1.5 h-1.5 rounded-full pointer-events-none ${
                                      allowed ? 'bg-[#065F46]' : 'bg-[#FEF08A]'
                                    }`}
                                  />
                                )}
                              </button>
                            );
                          })}
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <span className="text-[12px] text-[#64748B]">
                      {scheduleDirty
                        ? 'Bạn có thay đổi chưa lưu trên lưới 7×48.'
                        : 'Đang đồng bộ trực tiếp với OGK-Agent.'}
                    </span>
                    <button
                      type="button"
                      disabled={pendingActionKey === 'schedule-matrix'}
                      onClick={async () => {
                        const ok = await onUpdateScheduleMatrix(
                          draftScheduleMatrix
                        );
                        if (ok !== false) setScheduleDirty(false);
                      }}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                    >
                      {pendingActionKey === 'schedule-matrix' && (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      )}
                      <span>Lưu ma trận lịch tuần 7×48</span>
                    </button>
                  </div>
                </div>
              );
            })()}
          </section>
        )}

        {activeTab === 'webfilter' && (
          <section className="space-y-4">
            <div>
              <h2 className="font-display text-2xl font-bold text-[#102A43] tracking-tight">
                Lọc web theo danh mục
              </h2>
              <p className="text-[14px] text-[#475569] mt-1 max-w-3xl leading-relaxed">
                Bảo vệ con khỏi nội dung độc hại bằng cách chặn theo{' '}
                <strong className="font-semibold text-[#102A43]">
                  danh mục/tên miền
                </strong>
                . Không giải mã HTTPS, không lưu lịch sử từng URL.
              </p>
            </div>

            <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
                <div>
                  <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase">
                    6 nhóm phân loại nội dung theo độ tuổi
                  </h3>
                  <p className="text-[12px] text-[#64748B] mt-0.5">
                    Chính sách áp dụng trực tiếp trên DNS Proxy cục bộ 127.0.0.1:53 (hỗ trợ chặn tên miền và toàn bộ tên miền con).
                  </p>
                </div>
                {onApplyWebPreset && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(
                      [
                        { id: '6-8', label: 'Mặc định 6–8t' },
                        { id: '9-11', label: 'Mặc định 9–11t' },
                        { id: '12-14', label: 'Mặc định 12–14t' },
                      ] as { id: AgeTierId; label: string }[]
                    ).map((preset) => (
                      <button
                        key={`web-preset-${preset.id}`}
                        type="button"
                        disabled={pendingActionKey === `web-preset-${preset.id}`}
                        onClick={() => onApplyWebPreset(preset.id)}
                        className={`px-2.5 py-1 rounded-lg border text-[11.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60 ${
                          selectedAgeTier === preset.id
                            ? 'bg-[#F0FDFA] border-[#0F766E] text-[#0F766E]'
                            : 'bg-[#F8FAFC] border-[#CBD5E1] text-[#334155] hover:border-[#0F766E]'
                        }`}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <div className="divide-y divide-[#EEF3F6]">
                {webCategories.map((cat) => (
                  <div
                    key={cat.id}
                    className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-1">
                      <span className="font-semibold text-[15px] text-[#102A43] block">
                        {cat.name}
                      </span>
                      {cat.policy !== 'allow' && (
                        <div className="text-[12.5px] text-[#475569] leading-snug">
                          <span className="font-semibold text-[#102A43]">
                            Lý do hiển thị cho con:
                          </span>{' '}
                          {cat.reason?.trim() ||
                            getDefaultWebReason(cat, cat.policy)}
                        </div>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto shrink-0">
                      {cat.policy !== 'allow' && (
                        <button
                          type="button"
                          disabled={pendingActionKey === `web-${cat.id}`}
                          onClick={() =>
                            openWebPolicyModal(
                              cat,
                              cat.policy === 'limit' ? 'limit' : 'block'
                            )
                          }
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[12px] font-semibold text-[#102A43] transition-colors cursor-pointer disabled:opacity-60"
                        >
                          <Pencil className="w-3 h-3" />
                          <span>Sửa lý do</span>
                        </button>
                      )}
                      <div
                        className="inline-flex items-center rounded-xl border border-[#DCE5EB] bg-[#F8FAFC] p-1"
                        role="group"
                        aria-label={`Chính sách cho ${cat.name}`}
                      >
                        <button
                          type="button"
                          disabled={pendingActionKey === `web-${cat.id}`}
                          onClick={() => handleWebPolicySelect(cat, 'block')}
                          className={`px-3.5 py-1.5 rounded-lg text-[12.5px] font-semibold transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60 ${
                            cat.policy === 'block'
                              ? 'bg-[#E11D48] text-white shadow-xs'
                              : 'text-[#64748B] hover:text-[#102A43]'
                          }`}
                        >
                          Chặn
                        </button>
                        <button
                          type="button"
                          disabled={pendingActionKey === `web-${cat.id}`}
                          onClick={() => handleWebPolicySelect(cat, 'limit')}
                          className={`px-3.5 py-1.5 rounded-lg text-[12.5px] font-semibold transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60 ${
                            cat.policy === 'limit'
                              ? 'bg-[#D97706] text-white shadow-xs'
                              : 'text-[#64748B] hover:text-[#102A43]'
                          }`}
                        >
                          Hạn chế
                        </button>
                        <button
                          type="button"
                          disabled={pendingActionKey === `web-${cat.id}`}
                          onClick={() => handleWebPolicySelect(cat, 'allow')}
                          className={`px-3.5 py-1.5 rounded-lg text-[12.5px] font-semibold transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60 ${
                            cat.policy === 'allow'
                              ? 'bg-[#0D9488] text-white shadow-xs'
                              : 'text-[#64748B] hover:text-[#102A43]'
                          }`}
                        >
                          Cho phép
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white rounded-2xl border border-[#A7F3D0] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)] space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-[#059669]" />
                  <h3 className="font-display text-[13px] font-bold tracking-wide text-[#065F46] uppercase">
                    Ngoại lệ an toàn luôn mở (Không thể chặn)
                  </h3>
                </div>
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-[#ECFDF5] border border-[#A7F3D0] text-[#065F46] text-[11.5px] font-semibold">
                  <Lock className="w-3 h-3" />
                  <span>Cố định theo quy tắc an toàn</span>
                </span>
              </div>
              <div className="divide-y divide-[#EEF3F6]">
                {PROTECTED_WEB_EXCEPTIONS.map((item) => (
                  <div
                    key={item.id}
                    className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="font-semibold text-[14.5px] text-[#102A43]">
                        {item.title}
                      </div>
                      <div className="text-[12.5px] text-[#475569]">
                        {item.description}
                      </div>
                      <div className="text-[11.5px] text-[#0F766E] font-mono-num">
                        Ví dụ: {item.examples.join(' · ')}
                      </div>
                    </div>
                    <span className="px-3.5 py-1.5 rounded-xl bg-[#D1FAE5] text-[#065F46] text-[12.5px] font-semibold whitespace-nowrap shrink-0 self-start sm:self-center">
                      Luôn cho phép
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white rounded-2xl border border-[#DFEAEE] px-5 py-4 flex items-center justify-between gap-4 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
              <div>
                <div className="font-semibold text-[15px] text-[#102A43]">
                  SafeSearch &amp; YouTube Hạn chế
                </div>
                <div className="text-[12.5px] text-[#64748B]">
                  Tự động lọc kết quả tìm kiếm và video không phù hợp lứa tuổi
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={safeSearchEnabled}
                aria-label="Bật hoặc tắt SafeSearch và YouTube Hạn chế"
                onClick={onToggleSafeSearch}
                className={`relative w-12 h-7 rounded-full transition-colors cursor-pointer shrink-0 ${
                  safeSearchEnabled ? 'bg-[#0D9488]' : 'bg-[#CBD5E1]'
                }`}
              >
                <span
                  className={`absolute top-1 left-1 w-5 h-5 rounded-full bg-white shadow-xs transition-transform ${
                    safeSearchEnabled ? 'translate-x-5' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>

            <div className="rounded-xl bg-[#FFFBEB] border border-[#FDE68A] px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-[13.5px] text-[#78350F]">
              <div className="flex items-center gap-2.5">
                <Lock className="w-4 h-4 text-[#D97706] shrink-0" />
                <span>
                  Khi một trang bị chặn, con thấy trang giải thích lý do (mang
                  tính giáo dục), không chỉ là “Truy cập bị từ chối”.
                </span>
              </div>
              <button
                type="button"
                onClick={() => setShowBlockedPreview((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-[#FCD34D] text-[#92400E] text-[12.5px] font-semibold hover:bg-[#FEF3C7] transition-colors cursor-pointer"
              >
                <Eye className="w-3.5 h-3.5" />
                <span>{showBlockedPreview ? 'Ẩn xem trước' : 'Xem thử trang giải thích'}</span>
              </button>
            </div>

            {showBlockedPreview && (() => {
              const sampleCat =
                webCategories.find((c) => c.policy === 'block') ||
                webCategories.find((c) => c.policy === 'limit');
              const sampleTitle = sampleCat
                ? sampleCat.name
                : 'Cờ bạc / Nội dung không phù hợp';
              const sampleReason = sampleCat
                ? sampleCat.reason?.trim() ||
                  getDefaultWebReason(
                    sampleCat,
                    sampleCat.policy === 'limit' ? 'limit' : 'block'
                  )
                : `Theo thỏa thuận gia đình ngày ${
                    deviceInfo.consentDate || 'hôm nay'
                  }, danh mục này tạm khóa để bảo vệ an toàn cho con.`;
              return (
                <div className="rounded-2xl bg-gradient-to-br from-[#F0F9FF] to-[#FFFFFF] border border-[#BAE6FD] p-5 space-y-2">
                  <div className="text-[12px] font-bold uppercase tracking-wide text-[#0284C7]">
                    Trang hiển thị trên trình duyệt của Bé {displayChildName} khi gặp trang bị chặn
                  </div>
                  <div className="font-display font-bold text-[16px] text-[#102A43]">
                    Trang này thuộc danh mục “{sampleTitle}”
                  </div>
                  <p className="text-[13.5px] text-[#334155]">
                    <strong className="font-semibold text-[#102A43]">
                      Lý do từ bố mẹ:
                    </strong>{' '}
                    {sampleReason}
                  </p>
                  <p className="text-[12.5px] text-[#64748B]">
                    Nếu con cần dùng cho bài học, con có thể bấm “Xin bố mẹ mở”
                    để gửi lời nhắn.
                  </p>
                </div>
              );
            })()}

            {/* Card: DNS Proxy 127.0.0.1:53 & SafeSearch Verification */}
            <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)] space-y-4 min-w-0 overflow-hidden">
              <div className="flex flex-col gap-3">
                <div className="min-w-0">
                  <h3 className="font-display font-bold text-[15.5px] text-[#102A43] flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-[#0F766E] shrink-0" />
                    <span>DNS Proxy cục bộ (127.0.0.1:53) &amp; Cưỡng chế SafeSearch</span>
                  </h3>
                  <p className="text-[12.5px] text-[#64748B] mt-0.5 leading-relaxed">
                    Lọc tên miền &amp; toàn bộ tên miền con (NXDOMAIN) và ánh xạ công cụ tìm kiếm sang SafeSearch bằng bản ghi CNAME + A.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#ECFDF5] border border-[#A7F3D0] text-[#065F46] text-[12px] font-semibold font-mono-num max-w-full break-words">
                    <span className="w-2 h-2 rounded-full bg-[#10B981] shrink-0" />
                    <span className="min-w-0">
                      {dnsStats?.host ?? '127.0.0.1'}:{dnsStats?.port ?? 53} ·{' '}
                      {dnsStats
                        ? `${dnsStats.totalQueries} truy vấn · ${dnsStats.blockedQueries} chặn · ${dnsStats.dohBlockedQueries ?? 0} DoH · ${dnsStats.safesearchRewrites} SafeSearch`
                        : 'UDP + TCP + Chống DoH'}
                    </span>
                  </span>
                  {dnsStats?.systemEnforcement && (
                    <span
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-[11.5px] font-semibold max-w-full break-words ${
                        dnsStats.systemEnforcement.systemDnsEnforced
                          ? 'bg-[#F0FDFA] border-[#99F6E4] text-[#0F766E]'
                          : 'bg-[#FFF7ED] border-[#FDBA74] text-[#9A3412]'
                      }`}
                    >
                      {dnsStats.systemEnforcement.systemDnsEnforced
                        ? `DNS OS${dnsStats.systemEnforcement.ipv6DnsHandled ? ' (IPv4+IPv6)' : ''} · ${
                            dnsStats.systemEnforcement.dohBrowserPolicyEnforced
                              ? 'Đã tắt DoH trình duyệt · '
                              : ''
                          }Khôi phục khi tắt`
                        : 'Chưa chuyển DNS OS sang 127.0.0.1 (cần quyền SYSTEM/Admin trên máy trẻ)'}
                    </span>
                  )}
                </div>
              </div>

              {(dnsStats?.bindError || dnsStats?.systemEnforcement?.lastError) && (
                <div className="rounded-xl border border-[#FECDD3] bg-[#FFF1F2] px-3.5 py-2.5 text-[12px] text-[#9F1239] flex items-start gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-[#E11D48]" />
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-semibold">
                      Cảnh báo DNS cục bộ trên máy trẻ chưa cưỡng chế đầy đủ:
                    </div>
                    <div className="break-words">
                      {dnsStats?.bindError || dnsStats?.systemEnforcement?.lastError}
                    </div>
                  </div>
                </div>
              )}

              {/* Usage guide */}
              <div className="rounded-xl border border-[#DCE8EB] bg-[#F8FAFC] p-3.5 space-y-2 text-[12.5px] text-[#334155]">
                <div className="flex items-center gap-2 font-display font-bold text-[#102A43] text-[13px]">
                  <Info className="w-4 h-4 text-[#0F766E] shrink-0" />
                  <span>Cách hoạt động &amp; Hướng dẫn sử dụng</span>
                </div>
                <ul className="space-y-1.5 list-disc pl-5 leading-relaxed">
                  <li>
                    <strong className="text-[#102A43]">Tự động chạy ngầm trên máy trẻ:</strong>{' '}
                    Khi <code className="font-mono-num bg-white px-1 py-0.5 rounded border border-[#E2E8F0]">OGKAgentService</code> chạy với quyền Administrator/SYSTEM, máy trẻ tự động trỏ DNS về{' '}
                    <code className="font-mono-num bg-white px-1 py-0.5 rounded border border-[#E2E8F0]">127.0.0.1:53</code>, tắt DNS-over-HTTPS (DoH) &amp; QUIC trên Chrome, Edge, Firefox, Cốc Cốc, Brave và ép kết quả tìm kiếm an toàn.
                  </li>
                  <li>
                    <strong className="text-[#102A43]">Bước 1 — Bật luật ở 6 nhóm phía trên:</strong>{' '}
                    Chọn <strong>Chặn</strong> (trả <code className="font-mono-num">NXDOMAIN</code> cho cả tên miền chính và tên miền con, VD: <code className="font-mono-num">facebook.com</code>, <code className="font-mono-num">www.facebook.com</code>, <code className="font-mono-num">fbcdn.net</code>) và bật công tắc <strong>SafeSearch &amp; YouTube Hạn chế</strong>.
                  </li>
                  <li>
                    <strong className="text-[#102A43]">Bước 2 — Kiểm tra nhanh bằng công cụ bên dưới:</strong>{' '}
                    Bấm vào 1 trong 4 thẻ SafeSearch, các mẫu nhanh hoặc nhập tên miền bất kỳ rồi bấm <strong>Kiểm tra nslookup</strong> để xem phản hồi DNS thực tế.
                  </li>
                  <li>
                    <strong className="text-[#102A43]">Lưu ý nếu trình duyệt trên máy trẻ vẫn mở được trang đã chặn:</strong>{' '}
                    Nếu Chrome/Edge đã mở sẵn trước khi cài Agent hoặc trước khi phụ huynh bấm <strong>Chặn</strong>, hãy đóng hoàn toàn và mở lại trình duyệt (để xóa cache DNS/kết nối cũ) và đảm bảo máy trẻ không bật VPN ngoài.
                  </li>
                </ul>
              </div>

              {/* SafeSearch DNS CNAME Mapping Reference */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {SAFESEARCH_PROVIDERS.map((sp) => (
                  <button
                    key={sp.provider}
                    type="button"
                    onClick={() => handleRunDnsTestClick(sp.sampleHost)}
                    className="min-w-0 text-left rounded-xl border border-[#E2E8F0] hover:border-[#0F766E] bg-[#F8FAFC] hover:bg-[#F0FDFA]/50 p-3 space-y-1 transition-colors cursor-pointer"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12.5px] font-bold text-[#102A43]">
                        {sp.provider}
                      </span>
                      <span className="text-[10.5px] font-semibold text-[#0F766E] shrink-0">
                        Bấm để thử ({dnsQueryType})
                      </span>
                    </div>
                    <div className="text-[11.5px] font-mono-num text-[#0F766E] break-all">
                      CNAME → {sp.cnameTarget}
                    </div>
                    <div className="text-[11.5px] font-mono-num text-[#64748B] break-all">
                      A → {sp.ipv4Address} ({sp.sampleHost})
                    </div>
                  </button>
                ))}
              </div>

              <div className="rounded-xl bg-[#0F172A] text-[#E2E8F0] px-4 py-2.5 text-[12px] font-mono-num flex flex-wrap items-center justify-between gap-2 min-w-0">
                <span className="break-all">
                  $ nslookup -type={dnsQueryType} {dnsQueryDomain.trim() || 'www.google.com'} 127.0.0.1
                </span>
                <span className="text-[#5EEAD4] break-all">
                  {dnsQueryType === 'CNAME'
                    ? '→ Truy vấn bản ghi định danh CNAME'
                    : dnsQueryType === 'AAAA'
                    ? '→ Truy vấn bản ghi IPv6 (AAAA)'
                    : '→ Truy vấn bản ghi IPv4 (A)'}
                </span>
              </div>

              {/* Live DNS Query Tester */}
              <div className="rounded-xl border border-[#E2E8F0] bg-[#FAFDFE] p-4 space-y-3 min-w-0">
                <div className="flex flex-col sm:flex-row gap-2 min-w-0">
                  <input
                    type="text"
                    value={dnsQueryDomain}
                    onChange={(e) => setDnsQueryDomain(e.target.value)}
                    placeholder="Nhập tên miền cần kiểm tra (VD: facebook.com, play.roblox.com, www.google.com)..."
                    className="flex-1 min-w-0 rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2 text-[13.5px] font-mono-num text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                  />
                  <div className="flex gap-2 shrink-0">
                    <select
                      value={dnsQueryType}
                      onChange={(e) => {
                        const nextType = e.target.value as 'A' | 'AAAA' | 'CNAME';
                        setDnsQueryType(nextType);
                        if (dnsTestResult && onTestDns) {
                          void handleRunDnsTestClick(dnsTestResult.domain, nextType);
                        }
                      }}
                      aria-label="Loại bản ghi DNS"
                      className="rounded-xl border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-mono-num font-semibold text-[#102A43] focus:outline-none focus:border-[#0F766E] cursor-pointer"
                    >
                      <option value="A">A (IPv4)</option>
                      <option value="CNAME">CNAME (Định danh)</option>
                      <option value="AAAA">AAAA (IPv6)</option>
                    </select>
                    <button
                      type="button"
                      disabled={dnsTestBusy || !onTestDns}
                      onClick={() => handleRunDnsTestClick()}
                      className="flex-1 sm:flex-initial inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13px] font-semibold cursor-pointer disabled:opacity-60 shrink-0"
                    >
                      {dnsTestBusy ? (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      ) : (
                        <Search className="w-4 h-4" />
                      )}
                      <span>Kiểm tra nslookup</span>
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 text-[11.5px] min-w-0">
                  <span className="text-[#64748B] font-medium">Mẫu nhanh ({dnsQueryType}):</span>
                  {[
                    { domain: 'www.facebook.com', label: 'www.facebook.com (mạng xã hội)' },
                    { domain: 'play.roblox.com', label: 'play.roblox.com (game/sub)' },
                    { domain: 'www.google.com', label: 'www.google.com (SafeSearch)' },
                    { domain: 'cloudflare-dns.com', label: 'cloudflare-dns.com (DoH)' },
                    { domain: 'dns.google', label: 'dns.google (DoH)' },
                    { domain: 'blocked-test-01.example.com', label: 'blocked-test-01.example.com' },
                    { domain: 'hust.edu.vn', label: 'hust.edu.vn (giáo dục)' },
                  ].map((sample) => (
                    <button
                      key={sample.domain}
                      type="button"
                      onClick={() => handleRunDnsTestClick(sample.domain)}
                      className="px-2.5 py-1 rounded-lg bg-white hover:bg-[#F0FDFA] border border-[#CBD5E1] text-[#334155] font-mono-num cursor-pointer max-w-full break-all text-left"
                    >
                      {sample.label}
                    </button>
                  ))}
                </div>

                {dnsTestResult && (() => {
                  const resQtype =
                    dnsTestResult.wireResponse?.qtype ??
                    dnsTestResult.qtype ??
                    dnsQueryType;
                  const resAnswers = dnsTestResult.wireResponse?.answers ?? [];
                  const rcodeText =
                    dnsTestResult.wireResponse?.rcodeLabel ?? dnsTestResult.rcode;
                  return (
                    <div
                      className={`rounded-xl border p-3.5 space-y-2 text-[12.5px] min-w-0 ${
                        dnsTestResult.action === 'block'
                          ? 'bg-[#FFF1F2] border-[#FDA4AF] text-[#881337]'
                          : dnsTestResult.action === 'safesearch'
                          ? 'bg-[#EFF6FF] border-[#93C5FD] text-[#1E3A8A]'
                          : 'bg-[#ECFDF5] border-[#A7F3D0] text-[#065F46]'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 min-w-0">
                        <div className="flex flex-wrap items-center gap-2 font-mono-num font-bold min-w-0">
                          <span className="break-all">{dnsTestResult.domain}</span>
                          <span className="px-2 py-0.5 rounded bg-white/90 text-[11px] text-[#0F766E]">
                            TYPE: {resQtype}
                          </span>
                          <span className="px-2 py-0.5 rounded bg-white/80 text-[11px]">
                            RCODE: {rcodeText}
                          </span>
                          <span className="px-2 py-0.5 rounded bg-white/80 text-[11px]">
                            Nhóm: {dnsTestResult.categoryName}
                          </span>
                          {dnsTestResult.subdomainInherited && (
                            <span className="px-2 py-0.5 rounded bg-white/90 text-[11px] break-all">
                              Kế thừa tên miền con từ {dnsTestResult.matchedRuleDomain}
                            </span>
                          )}
                          {dnsTestResult.protectedException && (
                            <span className="px-2 py-0.5 rounded bg-white/90 text-[11px]">
                              Miễn trừ an toàn
                            </span>
                          )}
                        </div>
                        <span className="font-bold uppercase text-[11px] shrink-0">
                          {dnsTestResult.action === 'block'
                            ? 'ĐÃ CHẶN'
                            : dnsTestResult.action === 'safesearch'
                            ? 'SAFESEARCH CNAME'
                            : 'CHO PHÉP'}
                        </span>
                      </div>
                      <p className="break-words">{dnsTestResult.reason}</p>
                      <div className="rounded-lg bg-white/85 border border-black/10 p-2.5 font-mono-num text-[11.5px] space-y-1 overflow-x-auto">
                        <div className="text-[11px] text-[#475569] border-b border-black/10 pb-1">
                          Truy vấn: nslookup -type={resQtype} {dnsTestResult.domain} 127.0.0.1 → RCODE: {rcodeText} ({resAnswers.length} bản ghi)
                        </div>
                        {resAnswers.length > 0 ? (
                          resAnswers.map((ans, idx) => (
                            <div key={`ans-${idx}`} className="break-all">
                              {ans.name} &nbsp; {ans.ttl} &nbsp; IN &nbsp;{' '}
                              <span className="px-1 rounded bg-[#0F766E]/10 text-[#0F766E] font-bold">
                                {ans.type}
                              </span>{' '}
                              &nbsp; <strong>{ans.value}</strong>
                            </div>
                          ))
                        ) : (
                          <div className="text-[11.5px] text-[#475569] italic">
                            {dnsTestResult.action === 'block'
                              ? `Không có bản ghi trả về (${rcodeText}): truy vấn loại ${resQtype} bị chặn tại DNS Proxy cục bộ.`
                              : resQtype === 'CNAME'
                              ? 'Không có bản ghi CNAME trực tiếp (tên miền gốc thường không dùng CNAME theo chuẩn DNS; hãy thử bản ghi A/AAAA hoặc subdomain dạng www.).'
                              : `Không có bản ghi ${resQtype} trả về từ máy chủ DNS (RCODE: ${rcodeText}).`}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })()}
              </div>

              {/* 6-Group Suggested Dataset + 50/20 Benchmark */}
              {(() => {
                const totalSuggestedCount = SUGGESTED_BENCHMARK_GROUPS.reduce(
                  (acc, g) =>
                    acc +
                    (activeBenchmarkDataset.suggestedGroups?.[g.id]?.length ??
                      g.domains.length),
                  0
                );
                const block50Count =
                  activeBenchmarkDataset.block50Domains?.length ?? 50;
                const edu20Count =
                  activeBenchmarkDataset.edu20Domains?.length ?? 20;
                const activeGroupMeta =
                  SUGGESTED_BENCHMARK_GROUPS.find(
                    (g) => g.id === benchmarkSelectedGroup
                  ) ?? SUGGESTED_BENCHMARK_GROUPS[0];
                const currentDatasetDomains = getCurrentBenchmarkDomainList();

                return (
                  <div className="rounded-xl border border-[#DCE8EB] bg-[#F8FAFC] p-4 space-y-3 min-w-0">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="font-display font-bold text-[14px] text-[#102A43]">
                          Bộ dữ liệu kiểm thử lọc web 6 nhóm ({totalSuggestedCount} mục gợi ý) &amp; Kiểm chuẩn {block50Count}/{edu20Count}
                        </div>
                        <p className="text-[12px] text-[#64748B]">
                          Cho phép thêm/sửa/xóa tên miền vào 6 nhóm gợi ý hoặc bộ kiểm chuẩn trước khi chạy kiểm tra.
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        {onUpdateBenchmarkDataset && (
                          <button
                            type="button"
                            onClick={() => {
                              setShowBenchmarkEditor((v) => !v);
                              setBenchmarkEditorError(null);
                              setEditingBenchmarkIdx(null);
                            }}
                            className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl border border-[#CBD5E1] bg-white hover:bg-[#F0FDFA] text-[#102A43] text-[12.5px] font-semibold cursor-pointer"
                          >
                            <Pencil className="w-3.5 h-3.5 text-[#0F766E]" />
                            <span>
                              {showBenchmarkEditor
                                ? 'Đóng chỉnh sửa'
                                : 'Thêm / sửa tên miền'}
                            </span>
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={dnsBenchmarkBusy || !onRunDnsBenchmark}
                          onClick={handleRunBenchmarkClick}
                          className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-xl bg-[#102A43] hover:bg-[#1E3A8A] text-white text-[13px] font-semibold cursor-pointer disabled:opacity-60"
                        >
                          {dnsBenchmarkBusy && (
                            <Loader2 className="w-4 h-4 animate-spin" />
                          )}
                          <span>Chạy bộ kiểm thử 6 nhóm</span>
                        </button>
                      </div>
                    </div>

                    {showBenchmarkEditor && onUpdateBenchmarkDataset && (
                      <div className="rounded-xl border border-[#CBD5E1] bg-white p-3.5 space-y-3 min-w-0">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap gap-1.5">
                            <button
                              type="button"
                              onClick={() => {
                                setBenchmarkEditorSection('suggested');
                                setEditingBenchmarkIdx(null);
                                setBenchmarkEditorError(null);
                              }}
                              className={`px-3 py-1.5 rounded-lg text-[12px] font-semibold cursor-pointer ${
                                benchmarkEditorSection === 'suggested'
                                  ? 'bg-[#0F766E] text-white'
                                  : 'bg-[#F1F5F9] text-[#475569]'
                              }`}
                            >
                              6 nhóm gợi ý ({totalSuggestedCount})
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setBenchmarkEditorSection('block50');
                                setEditingBenchmarkIdx(null);
                                setBenchmarkEditorError(null);
                              }}
                              className={`px-3 py-1.5 rounded-lg text-[12px] font-semibold cursor-pointer ${
                                benchmarkEditorSection === 'block50'
                                  ? 'bg-[#0F766E] text-white'
                                  : 'bg-[#F1F5F9] text-[#475569]'
                              }`}
                            >
                              Kiểm chuẩn chặn ({block50Count})
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setBenchmarkEditorSection('edu20');
                                setEditingBenchmarkIdx(null);
                                setBenchmarkEditorError(null);
                              }}
                              className={`px-3 py-1.5 rounded-lg text-[12px] font-semibold cursor-pointer ${
                                benchmarkEditorSection === 'edu20'
                                  ? 'bg-[#0F766E] text-white'
                                  : 'bg-[#F1F5F9] text-[#475569]'
                              }`}
                            >
                              Miền giáo dục ({edu20Count})
                            </button>
                          </div>
                          <button
                            type="button"
                            disabled={pendingActionKey === 'benchmark-dataset'}
                            onClick={handleResetBenchmarkDatasetClick}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-[#E2E8F0] hover:bg-[#F8FAFC] text-[11.5px] font-semibold text-[#475569] cursor-pointer disabled:opacity-50"
                          >
                            <RefreshCw className="w-3.5 h-3.5" />
                            <span>Khôi phục mặc định (60 / 50 / 20)</span>
                          </button>
                        </div>

                        {benchmarkEditorSection === 'suggested' && (
                          <div className="space-y-2">
                            <div className="flex flex-wrap gap-1.5">
                              {SUGGESTED_BENCHMARK_GROUPS.map((grp) => {
                                const cnt =
                                  activeBenchmarkDataset.suggestedGroups?.[
                                    grp.id
                                  ]?.length ?? grp.domains.length;
                                return (
                                  <button
                                    key={`bench-grp-${grp.id}`}
                                    type="button"
                                    onClick={() => {
                                      setBenchmarkSelectedGroup(grp.id);
                                      setEditingBenchmarkIdx(null);
                                      setBenchmarkEditorError(null);
                                    }}
                                    className={`px-2.5 py-1 rounded-lg text-[11.5px] font-semibold cursor-pointer ${
                                      benchmarkSelectedGroup === grp.id
                                        ? 'bg-[#102A43] text-white'
                                        : 'bg-[#F1F5F9] text-[#334155]'
                                    }`}
                                  >
                                    {grp.name} ({cnt})
                                  </button>
                                );
                              })}
                            </div>
                            <div className="text-[11.5px] text-[#64748B]">
                              Nguyên tắc nhóm <strong className="text-[#102A43]">{activeGroupMeta.name}</strong>: {activeGroupMeta.principle}
                            </div>
                          </div>
                        )}

                        <form
                          onSubmit={handleAddBenchmarkDomain}
                          className="flex flex-col sm:flex-row gap-2"
                        >
                          <input
                            type="text"
                            value={newBenchmarkDomain}
                            onChange={(e) => setNewBenchmarkDomain(e.target.value)}
                            placeholder="Thêm tên miền kiểm thử (VD: new-app.example.com)..."
                            className="flex-1 min-w-0 rounded-xl border border-[#CBD5E1] px-3 py-1.5 text-[12.5px] font-mono-num text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                          />
                          <button
                            type="submit"
                            disabled={
                              pendingActionKey === 'benchmark-dataset' ||
                              !newBenchmarkDomain.trim()
                            }
                            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[12.5px] font-semibold cursor-pointer disabled:opacity-50 shrink-0"
                          >
                            <Plus className="w-3.5 h-3.5" />
                            <span>Thêm vào danh sách</span>
                          </button>
                        </form>

                        {benchmarkEditorError && (
                          <div className="text-[12px] font-medium text-[#BE123C]">
                            {benchmarkEditorError}
                          </div>
                        )}

                        <div className="max-h-56 overflow-y-auto rounded-xl border border-[#E2E8F0] divide-y divide-[#F1F5F9]">
                          {currentDatasetDomains.length === 0 ? (
                            <div className="px-3.5 py-4 text-center text-[12px] text-[#64748B]">
                              Chưa có tên miền nào trong mục này.
                            </div>
                          ) : (
                            currentDatasetDomains.map((dom, idx) => (
                              <div
                                key={`${benchmarkEditorSection}-${benchmarkSelectedGroup}-${idx}-${dom}`}
                                className="px-3 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[12px]"
                              >
                                {editingBenchmarkIdx === idx ? (
                                  <div className="flex flex-1 items-center gap-2 min-w-0">
                                    <input
                                      type="text"
                                      value={editingBenchmarkValue}
                                      onChange={(e) =>
                                        setEditingBenchmarkValue(e.target.value)
                                      }
                                      className="flex-1 min-w-0 rounded-lg border border-[#0F766E] px-2.5 py-1 text-[12px] font-mono-num text-[#102A43]"
                                    />
                                    <button
                                      type="button"
                                      disabled={
                                        pendingActionKey === 'benchmark-dataset'
                                      }
                                      onClick={() => handleSaveBenchmarkEdit(idx)}
                                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#0F766E] text-white text-[11.5px] font-semibold cursor-pointer"
                                    >
                                      <Check className="w-3 h-3" />
                                      <span>Lưu</span>
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => setEditingBenchmarkIdx(null)}
                                      className="px-2 py-1 rounded-lg bg-[#F1F5F9] text-[#475569] text-[11.5px] font-semibold cursor-pointer"
                                    >
                                      Hủy
                                    </button>
                                  </div>
                                ) : (
                                  <>
                                    <span className="font-mono-num font-medium text-[#102A43] break-all">
                                      {idx + 1}. {dom}
                                    </span>
                                    <div className="flex items-center gap-1.5 shrink-0">
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setEditingBenchmarkIdx(idx);
                                          setEditingBenchmarkValue(dom);
                                          setBenchmarkEditorError(null);
                                        }}
                                        className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-[#E2E8F0] hover:bg-[#F8FAFC] text-[11px] font-semibold text-[#334155] cursor-pointer"
                                      >
                                        <Pencil className="w-3 h-3" />
                                        <span>Sửa</span>
                                      </button>
                                      <button
                                        type="button"
                                        disabled={
                                          pendingActionKey === 'benchmark-dataset'
                                        }
                                        onClick={() =>
                                          handleDeleteBenchmarkDomain(idx)
                                        }
                                        className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-[#FECDD3] hover:bg-[#FFF1F2] text-[11px] font-semibold text-[#BE123C] cursor-pointer disabled:opacity-50"
                                      >
                                        <Trash2 className="w-3 h-3" />
                                        <span>Xóa</span>
                                      </button>
                                    </div>
                                  </>
                                )}
                              </div>
                            ))
                          )}
                        </div>
                      </div>
                    )}

                {dnsBenchmarkResult && (
                  <div className="space-y-3">
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                      <div
                        className={`rounded-xl border p-3 ${
                          dnsBenchmarkResult.passedBlockThreshold95
                            ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#065F46]'
                            : 'bg-[#FFF1F2] border-[#FDA4AF] text-[#881337]'
                        }`}
                      >
                        <div className="text-[11.5px] font-semibold">
                          Tỷ lệ chặn bộ 50 tên miền
                        </div>
                        <div className="font-display font-extrabold text-[22px] tabular-nums">
                          {dnsBenchmarkResult.blockedCount}/
                          {dnsBenchmarkResult.totalBlockTestDomains} (
                          {dnsBenchmarkResult.blockRatePercent}%)
                        </div>
                        <div className="text-[11px]">
                          {dnsBenchmarkResult.passedBlockThreshold95
                            ? '✓ Đạt chuẩn ≥ 95%'
                            : 'Chưa đạt ngưỡng 95% (kiểm tra chính sách nhóm)'}
                        </div>
                      </div>
                      <div
                        className={`rounded-xl border p-3 ${
                          dnsBenchmarkResult.passedZeroFalsePositives
                            ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#065F46]'
                            : 'bg-[#FFF1F2] border-[#FDA4AF] text-[#881337]'
                        }`}
                      >
                        <div className="text-[11.5px] font-semibold">
                          Dương tính giả trên 20 miền giáo dục
                        </div>
                        <div className="font-display font-extrabold text-[22px] tabular-nums">
                          {dnsBenchmarkResult.eduFalsePositives}/
                          {dnsBenchmarkResult.totalEduTestDomains}
                        </div>
                        <div className="text-[11px]">
                          {dnsBenchmarkResult.passedZeroFalsePositives
                            ? '✓ 0 dương tính giả (*.edu, *.edu.vn mở)'
                            : 'Có miền giáo dục bị chặn'}
                        </div>
                      </div>
                      <div className="rounded-xl border bg-[#EFF6FF] border-[#BFDBFE] text-[#1E3A8A] p-3">
                        <div className="text-[11.5px] font-semibold">
                          SafeSearch DNS &amp; Chặn DoH
                        </div>
                        <div className="font-display font-extrabold text-[22px] tabular-nums">
                          {
                            dnsBenchmarkResult.safesearchChecks.filter(
                              (c) => c.safeSearchApplied
                            ).length
                          }
                          /{dnsBenchmarkResult.safesearchChecks.length} SafeSearch
                        </div>
                        <div className="text-[11px]">
                          {dnsBenchmarkResult.suggestedDataset
                            ? `Bộ 6 nhóm (${dnsBenchmarkResult.suggestedDataset.totalDomains} mục): ${
                                dnsBenchmarkResult.suggestedDataset.overallPassed
                                  ? '✓ Đạt 6/6 nhóm'
                                  : 'Cần xem chi tiết'
                              }`
                            : 'Google · Bing · DuckDuckGo · YouTube'}
                        </div>
                      </div>
                    </div>

                    {dnsBenchmarkResult.suggestedDataset && (
                      <div className="rounded-xl border border-[#DCE8EB] bg-white overflow-hidden">
                        <div className="px-3.5 py-2.5 bg-[#F1F6F9] border-b border-[#E2E8F0] flex items-center justify-between text-[12px] font-bold text-[#102A43]">
                          <span>
                            Kết quả Bộ dữ liệu kiểm thử gợi ý ({dnsBenchmarkResult.suggestedDataset.totalDomains} mục · 6 nhóm)
                          </span>
                          <span className="text-[#0F766E]">
                            {dnsBenchmarkResult.suggestedDataset.overallPassed
                              ? '✓ Đạt toàn bộ 6/6 nhóm'
                              : 'Đang theo cấu hình tùy chỉnh'}
                          </span>
                        </div>
                        <div className="divide-y divide-[#F1F5F9]">
                          {dnsBenchmarkResult.suggestedDataset.groups.map((grp) => (
                            <div
                              key={grp.id}
                              className="px-3.5 py-2.5 grid grid-cols-1 md:grid-cols-[190px_60px_1fr_auto] gap-2 items-center text-[12px]"
                            >
                              <div className="font-semibold text-[#102A43]">
                                {grp.name}
                              </div>
                              <div className="font-mono-num font-bold text-[#0F766E]">
                                {grp.actualCount} mục
                              </div>
                              <div className="text-[#64748B]">
                                {grp.principle}
                              </div>
                              <span
                                className={`px-2.5 py-1 rounded-lg text-[11px] font-bold justify-self-start md:justify-self-end ${
                                  grp.passed
                                    ? 'bg-[#ECFDF5] text-[#065F46]'
                                    : 'bg-[#FFF1F2] text-[#BE123C]'
                                }`}
                              >
                                {grp.summary}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <button
                      type="button"
                      onClick={() => setShowBenchmarkDetails((v) => !v)}
                      className="text-[12px] font-semibold text-[#0F766E] hover:underline cursor-pointer"
                    >
                      {showBenchmarkDetails
                        ? 'Ẩn chi tiết 50 miền kiểm thử & 20 miền giáo dục'
                        : 'Xem chi tiết từng tên miền trong bộ 50 / 20'}
                    </button>

                    {showBenchmarkDetails && (
                      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                        <div className="rounded-xl border border-[#E2E8F0] bg-white p-3 max-h-60 overflow-y-auto space-y-1 text-[11.5px] font-mono-num">
                          <div className="font-sans font-bold text-[#102A43] mb-1">
                            Bộ 50 tên miền kiểm thử (bao gồm subdomain)
                          </div>
                          {dnsBenchmarkResult.blockResults.map((row) => (
                            <div
                              key={row.domain}
                              className="flex items-center justify-between gap-2 py-0.5 border-b border-[#F1F5F9]"
                            >
                              <span className="truncate">{row.domain}</span>
                              <span
                                className={
                                  row.blocked
                                    ? 'text-[#059669] font-bold shrink-0'
                                    : 'text-[#BE123C] font-bold shrink-0'
                                }
                              >
                                {row.blocked ? 'NXDOMAIN ✓' : 'ALLOW'}
                              </span>
                            </div>
                          ))}
                        </div>
                        <div className="rounded-xl border border-[#E2E8F0] bg-white p-3 max-h-60 overflow-y-auto space-y-1 text-[11.5px] font-mono-num">
                          <div className="font-sans font-bold text-[#102A43] mb-1">
                            20 tên miền giáo dục (0 dương tính giả)
                          </div>
                          {dnsBenchmarkResult.eduResults.map((row) => (
                            <div
                              key={row.domain}
                              className="flex items-center justify-between gap-2 py-0.5 border-b border-[#F1F5F9]"
                            >
                              <span className="truncate">{row.domain}</span>
                              <span
                                className={
                                  !row.blocked
                                    ? 'text-[#059669] font-bold shrink-0'
                                    : 'text-[#BE123C] font-bold shrink-0'
                                }
                              >
                                {!row.blocked ? 'NOERROR ✓' : 'FALSE POS'}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
                );
              })()}
            </div>

            {/* Card: 6-Category Domain Classification Catalog */}
            {(() => {
              const allEntries = domainCatalogOverrides
                ? resolveDomainCatalogEntries(domainCatalogOverrides)
                : catalogData?.entries ?? DOMAIN_CLASSIFICATION_TABLE;
              const q = catalogSearch.trim().toLowerCase();
              const filteredEntries = allEntries.filter((row) => {
                if (
                  catalogCategoryFilter !== 'all' &&
                  row.categoryId !== catalogCategoryFilter
                ) {
                  return false;
                }
                if (!q) return true;
                return (
                  row.domain.toLowerCase().includes(q) ||
                  row.categoryName.toLowerCase().includes(q) ||
                  row.note.toLowerCase().includes(q)
                );
              });
              const overrideCount = domainCatalogOverrides?.length ?? 0;

              return (
                <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)] space-y-3 min-w-0">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0">
                      <h3 className="font-display font-bold text-[15px] text-[#102A43]">
                        Bảng phân loại tên miền 6 nhóm ({allEntries.length} mục an toàn)
                      </h3>
                      <p className="text-[12px] text-[#64748B]">
                        Phân loại mặc định 6 nhóm &amp; cho phép thêm/sửa/xóa tên miền. Khi bật Chặn/Giới hạn ở 6 nhóm phía trên sẽ tự động áp dụng lên các tên miền thuộc nhóm đó.
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      {overrideCount > 0 && onResetDomainCatalog && (
                        <button
                          type="button"
                          disabled={pendingActionKey === 'catalog-reset'}
                          onClick={handleResetCatalogClick}
                          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl border border-[#CBD5E1] bg-white hover:bg-[#FFF1F2] text-[12px] font-semibold text-[#475569] cursor-pointer disabled:opacity-50"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          <span>Khôi phục mặc định</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={handleToggleCatalogClick}
                        className="px-3.5 py-2 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] hover:bg-[#F0FDFA] text-[12.5px] font-semibold text-[#102A43] cursor-pointer"
                      >
                        {showDomainCatalog
                          ? 'Thu gọn bảng phân loại'
                          : `Xem & chỉnh sửa (${allEntries.length} mục)`}
                      </button>
                    </div>
                  </div>

                  {showDomainCatalog && (
                    <div className="space-y-3 pt-1">
                      {onAddDomainCatalogEntry && (() => {
                        const selectedPolicy =
                          webCategories.find(
                            (c) =>
                              (LEGACY_WEB_CATEGORY_MAP[c.id] ?? c.id) ===
                              newCatalogCategory
                          )?.policy ?? 'block';
                        return (
                          <form
                            onSubmit={handleAddCatalogSubmit}
                            className="rounded-xl border border-[#DCE8EB] bg-[#F8FAFC] p-3.5 space-y-2.5"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="text-[12.5px] font-bold text-[#102A43]">
                                Thêm hoặc gán tên miền vào 1 trong 6 nhóm
                              </span>
                              <span
                                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-lg text-[11.5px] font-semibold ${
                                  selectedPolicy === 'block'
                                    ? 'bg-[#FFF1F2] text-[#BE123C] border border-[#FECDD3]'
                                    : selectedPolicy === 'limit'
                                    ? 'bg-[#FEF3C7] text-[#B45309] border border-[#FDE68A]'
                                    : 'bg-[#ECFDF5] text-[#065F46] border border-[#A7F3D0]'
                                }`}
                              >
                                Luật nhóm đang chọn:{' '}
                                {selectedPolicy === 'block'
                                  ? 'Đang Chặn (NXDOMAIN)'
                                  : selectedPolicy === 'limit'
                                  ? 'Đang Hạn chế'
                                  : 'Đang Cho phép'}
                              </span>
                            </div>
                            <div className="grid grid-cols-1 md:grid-cols-[1.2fr_190px_1fr_auto] gap-2">
                              <input
                                type="text"
                                value={newCatalogDomain}
                                onChange={(e) => {
                                  const val = e.target.value;
                                  setNewCatalogDomain(val);
                                  setCatalogFormError(null);
                                  if (!newCatalogCatManuallyPicked) {
                                    setNewCatalogCategory(
                                      suggestDefaultWebCategory(val)
                                    );
                                  }
                                }}
                                placeholder="Tên miền (VD: hoclieu.vn, roblox-vn.com)..."
                                className="min-w-0 rounded-xl border border-[#CBD5E1] bg-white px-3 py-2 text-[12.5px] font-mono-num text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                              />
                              <select
                                value={newCatalogCategory}
                                onChange={(e) => {
                                  setNewCatalogCatManuallyPicked(true);
                                  setNewCatalogCategory(
                                    e.target.value as WebCategoryId
                                  );
                                  setCatalogFormError(null);
                                }}
                                aria-label="Chọn 1 trong 6 nhóm phân loại"
                                className="rounded-xl border border-[#CBD5E1] bg-white px-3 py-2 text-[12.5px] font-semibold text-[#102A43] focus:outline-none focus:border-[#0F766E] cursor-pointer"
                              >
                                {WEB_CATEGORIES_6.map((spec) => (
                                  <option key={`add-cat-${spec.id}`} value={spec.id}>
                                    {spec.name}
                                  </option>
                                ))}
                              </select>
                              <input
                                type="text"
                                value={newCatalogNote}
                                onChange={(e) => setNewCatalogNote(e.target.value)}
                                placeholder="Mô tả ngắn (không bắt buộc)..."
                                className="min-w-0 rounded-xl border border-[#CBD5E1] bg-white px-3 py-2 text-[12.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                              />
                              <button
                                type="submit"
                                disabled={
                                  pendingActionKey === 'catalog-add' ||
                                  !newCatalogDomain.trim()
                                }
                                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[12.5px] font-semibold cursor-pointer disabled:opacity-50 shrink-0"
                              >
                                {pendingActionKey === 'catalog-add' ? (
                                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                                ) : (
                                  <Plus className="w-3.5 h-3.5" />
                                )}
                                <span>Lưu &amp; áp dụng ngay</span>
                              </button>
                            </div>
                            {catalogFormError && (
                              <div className="text-[12px] font-medium text-[#BE123C]">
                                {catalogFormError}
                              </div>
                            )}
                          </form>
                        );
                      })()}

                      <div className="flex flex-col sm:flex-row gap-2">
                        <input
                          type="text"
                          value={catalogSearch}
                          onChange={(e) => setCatalogSearch(e.target.value)}
                          placeholder="Tìm theo tên miền hoặc mô tả..."
                          className="flex-1 rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                        />
                        <div className="flex flex-wrap gap-1">
                          <button
                            type="button"
                            onClick={() => setCatalogCategoryFilter('all')}
                            className={`px-2.5 py-1.5 rounded-lg text-[11.5px] font-semibold cursor-pointer ${
                              catalogCategoryFilter === 'all'
                                ? 'bg-[#102A43] text-white'
                                : 'bg-[#F1F5F9] text-[#475569]'
                            }`}
                          >
                            Tất cả ({allEntries.length})
                          </button>
                          {WEB_CATEGORIES_6.map((spec) => (
                            <button
                              key={`cat-tab-${spec.id}`}
                              type="button"
                              onClick={() => setCatalogCategoryFilter(spec.id)}
                              className={`px-2.5 py-1.5 rounded-lg text-[11.5px] font-semibold cursor-pointer ${
                                catalogCategoryFilter === spec.id
                                  ? 'bg-[#0F766E] text-white'
                                  : 'bg-[#F1F5F9] text-[#475569]'
                              }`}
                            >
                              {spec.name}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="max-h-80 overflow-y-auto rounded-xl border border-[#E2E8F0] divide-y divide-[#F1F5F9]">
                        {filteredEntries.map((row) => {
                          const isEditingRow =
                            editingCatalogDomain === row.domain;
                          return (
                            <div
                              key={row.domain}
                              className="px-3.5 py-2.5 flex flex-col lg:flex-row lg:items-center justify-between gap-2 text-[12.5px]"
                            >
                              {isEditingRow ? (
                                <div className="flex-1 grid grid-cols-1 sm:grid-cols-[1fr_170px_1fr_auto] gap-2 items-center">
                                  <input
                                    type="text"
                                    value={editCatalogDomainValue}
                                    onChange={(e) =>
                                      setEditCatalogDomainValue(e.target.value)
                                    }
                                    className="rounded-lg border border-[#0F766E] px-2.5 py-1 text-[12px] font-mono-num text-[#102A43]"
                                  />
                                  <select
                                    value={editCatalogCategory}
                                    onChange={(e) =>
                                      setEditCatalogCategory(
                                        e.target.value as WebCategoryId
                                      )
                                    }
                                    className="rounded-lg border border-[#CBD5E1] bg-white px-2 py-1 text-[12px] font-semibold text-[#102A43]"
                                  >
                                    {WEB_CATEGORIES_6.map((spec) => (
                                      <option
                                        key={`edit-cat-${spec.id}`}
                                        value={spec.id}
                                      >
                                        {spec.name}
                                      </option>
                                    ))}
                                  </select>
                                  <input
                                    type="text"
                                    value={editCatalogNote}
                                    onChange={(e) =>
                                      setEditCatalogNote(e.target.value)
                                    }
                                    placeholder="Mô tả..."
                                    className="rounded-lg border border-[#CBD5E1] px-2.5 py-1 text-[12px] text-[#102A43]"
                                  />
                                  <div className="flex items-center gap-1.5 shrink-0">
                                    <button
                                      type="button"
                                      onClick={() =>
                                        handleSaveCatalogEdit(row.domain)
                                      }
                                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#0F766E] text-white text-[11.5px] font-semibold cursor-pointer"
                                    >
                                      <Check className="w-3 h-3" />
                                      <span>Lưu</span>
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() =>
                                        setEditingCatalogDomain(null)
                                      }
                                      className="px-2.5 py-1 rounded-lg bg-[#F1F5F9] text-[#475569] text-[11.5px] font-semibold cursor-pointer"
                                    >
                                      Hủy
                                    </button>
                                  </div>
                                </div>
                              ) : (
                                <>
                                  <div className="min-w-0">
                                    <div className="flex flex-wrap items-center gap-2">
                                      <span className="font-mono-num font-semibold text-[#102A43] break-all">
                                        {row.domain}
                                      </span>
                                      {row.source === 'custom' && (
                                        <span className="px-1.5 py-0.5 rounded bg-[#CCFBF1] text-[#0F766E] text-[10.5px] font-bold">
                                          Tùy chỉnh
                                        </span>
                                      )}
                                      {row.source === 'edited' && (
                                        <span className="px-1.5 py-0.5 rounded bg-[#FEF3C7] text-[#B45309] text-[10.5px] font-bold">
                                          Đã sửa
                                        </span>
                                      )}
                                    </div>
                                    <div className="text-[#64748B] text-[12px] break-words">
                                      {row.note}
                                    </div>
                                  </div>
                                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                                    {(() => {
                                      const rowPol =
                                        webCategories.find(
                                          (c) =>
                                            (LEGACY_WEB_CATEGORY_MAP[c.id] ?? c.id) ===
                                            row.categoryId
                                        )?.policy ?? 'block';
                                      return (
                                        <span
                                          className={`px-2 py-0.5 rounded-md text-[10.5px] font-bold ${
                                            rowPol === 'block'
                                              ? 'bg-[#FFF1F2] text-[#BE123C]'
                                              : rowPol === 'limit'
                                              ? 'bg-[#FEF3C7] text-[#B45309]'
                                              : 'bg-[#ECFDF5] text-[#065F46]'
                                          }`}
                                        >
                                          {rowPol === 'block'
                                            ? 'Chặn'
                                            : rowPol === 'limit'
                                            ? 'Hạn chế'
                                            : 'Mở'}
                                        </span>
                                      );
                                    })()}
                                    {onUpdateDomainCatalogEntry ? (
                                      <select
                                        value={row.categoryId}
                                        onChange={(e) =>
                                          handleQuickCategoryChange(
                                            row.domain,
                                            row.note,
                                            e.target.value as WebCategoryId
                                          )
                                        }
                                        aria-label={`Phân loại cho ${row.domain}`}
                                        className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] hover:border-[#0F766E] px-2 py-1 text-[11.5px] font-semibold text-[#334155] cursor-pointer"
                                      >
                                        {WEB_CATEGORIES_6.map((spec) => (
                                          <option
                                            key={`row-cat-${row.domain}-${spec.id}`}
                                            value={spec.id}
                                          >
                                            {spec.name}
                                          </option>
                                        ))}
                                      </select>
                                    ) : (
                                      <span className="px-2 py-0.5 rounded-md bg-[#F1F5F9] text-[#334155] text-[11px] font-semibold">
                                        {row.categoryName}
                                      </span>
                                    )}
                                    {onUpdateDomainCatalogEntry && (
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setEditingCatalogDomain(row.domain);
                                          setEditCatalogDomainValue(row.domain);
                                          setEditCatalogCategory(
                                            row.categoryId
                                          );
                                          setEditCatalogNote(row.note);
                                          setCatalogFormError(null);
                                        }}
                                        className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-[#E2E8F0] hover:bg-[#F8FAFC] text-[11px] font-semibold text-[#334155] cursor-pointer"
                                      >
                                        <Pencil className="w-3 h-3" />
                                        <span>Sửa</span>
                                      </button>
                                    )}
                                    {onDeleteDomainCatalogEntry && (
                                      <button
                                        type="button"
                                        disabled={
                                          pendingActionKey ===
                                          `catalog-del-${row.domain}`
                                        }
                                        onClick={() =>
                                          handleDeleteCatalogEntryClick(
                                            row.domain
                                          )
                                        }
                                        className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-[#FECDD3] hover:bg-[#FFF1F2] text-[11px] font-semibold text-[#BE123C] cursor-pointer disabled:opacity-50"
                                      >
                                        <Trash2 className="w-3 h-3" />
                                        <span>Xóa</span>
                                      </button>
                                    )}
                                  </div>
                                </>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              );
            })()}
          </section>
        )}

        {activeTab === 'reports' && (
          <section className="space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
              <div>
                <h2 className="font-display text-2xl font-bold text-[#102A43] tracking-tight">
                  Báo cáo
                </h2>
                <p className="text-[14px] text-[#475569] mt-1">
                  Chỉ thống kê{' '}
                  <strong className="font-semibold text-[#102A43]">
                    thời lượng tổng hợp
                  </strong>
                  . Bé {displayChildName} cũng xem được chính báo cáo đồng bộ này để tự nhìn lại.
                </p>
              </div>
              <div className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-white border border-[#DFEAEE] text-[13px] text-[#102A43]">
                <span>Tổng tuần:</span>
                <strong className="font-display font-extrabold text-[#0F766E] tabular-nums">
                  {reports.weeklyTotalDuration}
                </strong>
                <span className="text-[#CBD5E1]">·</span>
                <span>Hôm nay:</span>
                <strong className="font-display font-bold tabular-nums">
                  {formatDuration(usedMinutesToday)}
                </strong>
              </div>
            </div>

            {/* Synchronized Weekly Chart */}
            <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase">
                  Thời gian dùng máy trong tuần (T2–CN)
                </h3>
                <div className="flex items-center gap-3 text-[11.5px] text-[#64748B]">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-xs bg-[#0D9488]" />
                    Trong mức giới hạn
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-xs bg-[#F59E0B]" />
                    Cuối tuần / vượt ngưỡng
                  </span>
                </div>
              </div>

              {weeklyUsage.length === 0 ? (
                <div className="mt-4 rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-6 text-center text-[13px] text-[#64748B]">
                  Chưa có dữ liệu thời lượng theo ngày trong tuần.
                </div>
              ) : (
                <div className="relative mt-5 h-48 flex items-end justify-between gap-3 px-2 pt-5">
                  {weeklyUsage.map((item) => {
                    const maxMinutes = Math.max(
                      160,
                      ...weeklyUsage.map((d) => d.minutes)
                    );
                    const heightPct = Math.max(
                      4,
                      Math.round((item.minutes / maxMinutes) * 100)
                    );
                    return (
                      <div
                        key={item.day}
                        className="group flex-1 flex flex-col items-center h-full justify-end gap-1.5"
                      >
                        <span className="text-[11.5px] font-semibold text-[#475569] tabular-nums">
                          {item.minutes}p
                        </span>
                        <div className="w-full max-w-[38px] flex-1 flex items-end">
                          <div
                            className={`w-full rounded-t-xl transition-all duration-300 ${
                              item.overLimit
                                ? 'bg-gradient-to-b from-[#FBBF24] to-[#D97706]'
                                : 'bg-gradient-to-b from-[#14B8A6] to-[#0F766E]'
                            }`}
                            style={{ height: `${heightPct}%` }}
                            title={`${item.day}: ${item.minutes} phút`}
                          />
                        </div>
                        <span className="text-[12px] font-semibold text-[#64748B]">
                          {item.day}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
              <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
                <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase mb-4">
                  Top ứng dụng tuần này
                </h3>
                <div className="space-y-3">
                  {reports.topWeeklyApps.length === 0 ? (
                    <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-6 text-center text-[13px] text-[#64748B]">
                      Chưa ghi nhận thời lượng sử dụng ứng dụng trong tuần này từ OGK-Agent.
                    </div>
                  ) : (
                    reports.topWeeklyApps.map((app) => (
                      <div
                        key={app.id}
                        className="flex items-center justify-between gap-3 p-3.5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC]"
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <AppIconTile type={app.iconType} size="sm" />
                          <div className="min-w-0">
                            <div className="font-semibold text-[14.5px] text-[#102A43] truncate">
                              {app.name}
                            </div>
                            <div className="text-[12.5px] text-[#64748B]">
                              {app.category}
                            </div>
                          </div>
                        </div>
                        <span className="font-display font-bold text-[15px] text-[#102A43] tabular-nums shrink-0">
                          {app.duration}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)] flex flex-col justify-between gap-5">
                <div>
                  <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase mb-4">
                    Phân bổ theo nhóm
                  </h3>

                  <div className="flex flex-col sm:flex-row items-center gap-6">
                    {/* Multi-segment Donut Chart */}
                    <div className="relative w-32 h-32 shrink-0 flex items-center justify-center">
                      <svg
                        className="w-32 h-32 -rotate-90"
                        viewBox="0 0 120 120"
                        aria-hidden="true"
                      >
                        {reports.categoryDistribution.length === 0 ? (
                          <circle
                            cx="60"
                            cy="60"
                            r={reportRadius}
                            fill="none"
                            stroke="#E2E8F0"
                            strokeWidth="16"
                          />
                        ) : (
                          reports.categoryDistribution.map((group, idx) => {
                            const dash =
                              (group.percent / 100) * reportCircumference;
                            const offset =
                              -(cumulativePercent / 100) * reportCircumference;
                            cumulativePercent += group.percent;
                            return (
                              <circle
                                key={group.name}
                                cx="60"
                                cy="60"
                                r={reportRadius}
                                fill="none"
                                stroke={
                                  group.color ||
                                  reportPalette[idx % reportPalette.length]
                                }
                                strokeWidth="16"
                                strokeDasharray={`${dash} ${reportCircumference}`}
                                strokeDashoffset={offset}
                              />
                            );
                          })
                        )}
                      </svg>
                      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                        <span className="font-display font-extrabold text-[16px] text-[#102A43] tabular-nums">
                          {reports.weeklyTotalDuration}
                        </span>
                        <span className="text-[11px] text-[#64748B]">
                          tổng tuần
                        </span>
                      </div>
                    </div>

                    <div className="flex-1 w-full space-y-3.5">
                      {reports.categoryDistribution.length === 0 ? (
                        <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-4 text-[13px] text-[#64748B]">
                          Chưa có dữ liệu phân bổ theo nhóm. Biểu đồ sẽ tự cập nhật khi máy trẻ gửi sự kiện sử dụng.
                        </div>
                      ) : (
                        reports.categoryDistribution.map((group, idx) => {
                          const color =
                            group.color ||
                            reportPalette[idx % reportPalette.length];
                          return (
                            <div key={group.name}>
                              <div className="flex items-center justify-between text-[13.5px] mb-1">
                                <span className="font-medium text-[#102A43] inline-flex items-center gap-2">
                                  <span
                                    className="w-2.5 h-2.5 rounded-xs"
                                    style={{ backgroundColor: color }}
                                  />
                                  {group.name}
                                </span>
                                <span className="font-bold text-[#102A43] tabular-nums">
                                  {group.percent}%
                                </span>
                              </div>
                              <div className="h-2 w-full rounded-full bg-[#E2E8F0] overflow-hidden">
                                <div
                                  className="h-full rounded-full"
                                  style={{
                                    width: `${group.percent}%`,
                                    backgroundColor: color,
                                  }}
                                />
                              </div>
                            </div>
                          );
                        })
                      )}
                    </div>
                  </div>
                </div>

                <div className="rounded-xl bg-[#F0FDFA] border border-[#CCFBF1] px-4 py-3 text-[13px] text-[#115E59] leading-relaxed">
                  📊 Chỉ lưu 7 trường tối giản (không ảnh chụp màn hình, không URL đầy đủ hay tham số truy vấn). Tự động xóa sau 90 ngày.
                </div>
              </div>
            </div>

            {/* Daily + Blocked Counters + Requests Summary */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
              <div className="rounded-2xl bg-white border border-[#DFEAEE] p-4 shadow-2xs">
                <div className="text-[11.5px] font-bold uppercase tracking-wide text-[#64748B]">
                  Thời lượng hôm nay
                </div>
                <div className="mt-1 font-display font-extrabold text-2xl text-[#102A43] tabular-nums">
                  {reports.dailyDurationLabel ?? formatDuration(usedMinutesToday)}
                </div>
                <div className="text-[12px] text-[#475569] mt-0.5">
                  Hạn mức: {formatDuration(dailyLimitMinutes)}/ngày
                </div>
              </div>
              <div className="rounded-2xl bg-white border border-[#DFEAEE] p-4 shadow-2xs">
                <div className="text-[11.5px] font-bold uppercase tracking-wide text-[#64748B]">
                  Tổng thời lượng tuần
                </div>
                <div className="mt-1 font-display font-extrabold text-2xl text-[#0F766E] tabular-nums">
                  {reports.weeklyTotalDuration}
                </div>
                <div className="text-[12px] text-[#475569] mt-0.5">
                  Đồng bộ từ 7 trường tối giản
                </div>
              </div>
              <div className="rounded-2xl bg-white border border-[#DFEAEE] p-4 shadow-2xs">
                <div className="text-[11.5px] font-bold uppercase tracking-wide text-[#64748B]">
                  Số lần bị chặn
                </div>
                <div className="mt-1 font-display font-extrabold text-2xl text-[#BE123C] tabular-nums">
                  {reports.totalBlockedCount ?? 0} lần
                </div>
                <div className="text-[12px] text-[#475569] mt-0.5 tabular-nums">
                  App: {reports.blockedAppsCount ?? 0} · Tên miền:{' '}
                  {reports.blockedDomainsCount ?? 0}
                </div>
              </div>
              <div className="rounded-2xl bg-white border border-[#DFEAEE] p-4 shadow-2xs">
                <div className="text-[11.5px] font-bold uppercase tracking-wide text-[#64748B]">
                  Yêu cầu của trẻ
                </div>
                <div className="mt-1 font-display font-extrabold text-2xl text-[#D97706] tabular-nums">
                  {requests.length} lượt
                </div>
                <div className="text-[12px] text-[#475569] mt-0.5 tabular-nums">
                  Đang chờ duyệt: {pendingCount}
                </div>
              </div>
            </div>

            {/* Top 10 Second-Level Domains + Child Request List */}
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
              <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)] space-y-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase">
                    Top 10 tên miền gốc (SLD — không lưu URL đầy đủ)
                  </h3>
                  <span className="text-[11.5px] text-[#0F766E] font-semibold">
                    eTLD+1 tối giản
                  </span>
                </div>
                {(reports.topDomains ?? []).length === 0 ? (
                  <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-6 text-center text-[13px] text-[#64748B]">
                    Chưa có truy vấn tên miền nào trong kỳ lưu trữ 90 ngày.
                  </div>
                ) : (
                  <div className="divide-y divide-[#EEF3F6] border border-[#E2E8F0] rounded-xl overflow-hidden">
                    {(reports.topDomains ?? []).slice(0, 10).map((dom, idx) => (
                      <div
                        key={dom.id || dom.domain}
                        className="px-3.5 py-2.5 flex items-center justify-between gap-3 bg-white"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span className="w-5 h-5 rounded-md bg-[#F1F5F9] text-[#475569] text-[11px] font-bold flex items-center justify-center shrink-0 tabular-nums">
                            {idx + 1}
                          </span>
                          <div className="min-w-0">
                            <div className="font-semibold text-[13.5px] text-[#102A43] font-mono-num truncate">
                              {dom.domain}
                            </div>
                            <div className="text-[11.5px] text-[#64748B]">
                              {dom.category}
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0 tabular-nums">
                          <span className="px-2 py-0.5 rounded-md bg-[#F0FDFA] text-[#0F766E] text-[11.5px] font-semibold">
                            {dom.queryCount} lượt
                          </span>
                          {dom.blockedCount > 0 && (
                            <span className="px-2 py-0.5 rounded-md bg-[#FFE4E6] text-[#BE123C] text-[11.5px] font-bold">
                              Chặn {dom.blockedCount}
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 shadow-[0_2px_10px_rgba(16,42,67,0.03)] space-y-3.5">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase">
                    Danh sách yêu cầu của Bé {displayChildName}
                  </h3>
                  <button
                    type="button"
                    onClick={() => onSelectTab('requests')}
                    className="text-[12px] font-semibold text-[#0F766E] hover:underline cursor-pointer"
                  >
                    Xử lý yêu cầu →
                  </button>
                </div>
                {requests.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-6 text-center text-[13px] text-[#64748B]">
                    Chưa có yêu cầu xin thêm giờ hoặc mở ứng dụng nào.
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {requests.slice(0, 6).map((req) => (
                      <div
                        key={`rep-req-${req.id}`}
                        className="p-3 rounded-xl border border-[#E2E8F0] bg-[#FAFDFE] flex items-center justify-between gap-3"
                      >
                        <div className="min-w-0">
                          <div className="font-semibold text-[13.5px] text-[#102A43] truncate">
                            {req.title}
                          </div>
                          <div className="text-[12px] text-[#64748B] truncate">
                            “{req.reason}” · {req.timestamp}
                          </div>
                        </div>
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold shrink-0 ${
                            req.status === 'approved'
                              ? 'bg-[#D1FAE5] text-[#065F46]'
                              : req.status === 'rejected'
                              ? 'bg-[#FFE4E6] text-[#BE123C]'
                              : 'bg-[#FEF3C7] text-[#B45309]'
                          }`}
                        >
                          {req.status === 'approved'
                            ? 'Đã duyệt'
                            : req.status === 'rejected'
                            ? 'Từ chối'
                            : 'Chờ duyệt'}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* 90-Day Retention & Simultaneous Wipe Control */}
            <div className="rounded-2xl bg-[#FFF1F2]/70 border border-[#FECDD3] p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <h3 className="font-display font-bold text-[15.5px] text-[#881337]">
                  Quyền riêng tư &amp; Lưu trữ 90 ngày
                </h3>
                <p className="text-[13px] text-[#9F1239] leading-relaxed max-w-2xl">
                  Dữ liệu hoạt động tự động xóa sau 90 ngày trên cả máy chủ và Agent. Bạn có thể xóa vĩnh viễn toàn bộ lịch sử, báo cáo, yêu cầu và bộ đệm Agent của Bé {displayChildName} bất cứ lúc nào.
                </p>
              </div>
              {confirmWipeData ? (
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={pendingActionKey?.startsWith('wipe-')}
                    onClick={async () => {
                      setConfirmWipeData(false);
                      await onWipeChildData(selectedChildId);
                    }}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#BE123C] hover:bg-[#9F1239] text-white text-[13px] font-semibold cursor-pointer disabled:opacity-60"
                  >
                    <Trash2 className="w-4 h-4" />
                    <span>Xác nhận xóa vĩnh viễn (Server + Agent)</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmWipeData(false)}
                    className="px-3.5 py-2 rounded-xl bg-white border border-[#CBD5E1] text-[13px] font-semibold text-[#475569] cursor-pointer"
                  >
                    Hủy
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setConfirmWipeData(true)}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-white hover:bg-[#FFE4E6] border border-[#FDA4AF] text-[#BE123C] text-[13.5px] font-semibold transition-colors cursor-pointer shrink-0 self-start sm:self-center"
                >
                  <Trash2 className="w-4 h-4" />
                  <span>Xóa toàn bộ dữ liệu của con tôi</span>
                </button>
              )}
            </div>
          </section>
        )}

        {activeTab === 'requests' && (
          <section className="space-y-4">
            <div>
              <h2 className="font-display text-2xl font-bold text-[#102A43] tracking-tight">
                Yêu cầu từ con
              </h2>
              <p className="text-[14px] text-[#475569] mt-1 max-w-3xl leading-relaxed">
                Con có thể xin thêm giờ hoặc xin mở một app, kèm lý do. Bạn duyệt
                hoặc từ chối — đây là điểm “đối thoại” thay vì cấm đoán.
              </p>
            </div>

            <div className="space-y-3.5">
              {requests.length === 0 ? (
                <div className="bg-white rounded-2xl border border-dashed border-[#CBD5E1] p-8 text-center text-[14px] text-[#64748B]">
                  Chưa có yêu cầu nào từ Bé {displayChildName}. Khi con bấm “Xin thêm giờ” trên OGK-Agent, yêu cầu sẽ hiển thị tại đây ngay lập tức.
                </div>
              ) : (
                requests.map((req) => {
                  const isPending = req.status === 'pending';
                  return (
                    <div
                      key={req.id}
                      className={`rounded-2xl border p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 transition-all ${
                        isPending
                          ? 'bg-gradient-to-r from-[#FFFBEB] to-[#FFFFFF] border-[#FCD34D] shadow-[0_4px_14px_-4px_rgba(245,158,11,0.18)]'
                          : 'bg-white border-[#DFEAEE]'
                      }`}
                    >
                      <div className="flex items-start gap-4 min-w-0">
                        <RequestIconTile type={req.iconType} />
                        <div className="min-w-0 space-y-1">
                          <div className="font-display font-bold text-[16px] text-[#102A43]">
                            {req.title}
                          </div>
                          <div className="text-[14px] text-[#334155] italic">
                            “{req.reason}”
                          </div>
                          <div className="text-[12.5px] text-[#64748B]">
                            {req.sender} · {req.timestamp}
                          </div>
                        </div>
                      </div>

                      <div className="flex items-center gap-2.5 shrink-0 self-end sm:self-center">
                        {isPending ? (
                          <>
                            <button
                              type="button"
                              disabled={pendingActionKey === req.id}
                              onClick={() => onResolveRequest(req.id, 'approved')}
                              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shadow-xs disabled:opacity-60"
                            >
                              {pendingActionKey === req.id && (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                              )}
                              <span>Duyệt</span>
                            </button>
                            <button
                              type="button"
                              disabled={pendingActionKey === req.id}
                              onClick={() => onResolveRequest(req.id, 'rejected')}
                              className="px-4 py-2 rounded-xl bg-white hover:bg-[#F8FAFC] border border-[#CBD5E1] text-[#334155] text-[13.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                            >
                              Từ chối
                            </button>
                          </>
                        ) : (
                          <span
                            className={`px-3.5 py-1.5 rounded-full text-[12.5px] font-semibold ${
                              req.status === 'approved'
                                ? 'bg-[#D1FAE5] text-[#065F46]'
                                : 'bg-[#FFE4E6] text-[#BE123C]'
                            }`}
                          >
                            {req.status === 'approved' ? 'Đã duyệt' : 'Đã từ chối'}
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            {/* Nhiệm vụ thưởng giờ cho con */}
            <div className="pt-4 border-t border-[#DFEAEE] space-y-4">
              <div>
                <h3 className="font-display text-xl font-bold text-[#102A43] tracking-tight flex items-center gap-2">
                  <Award className="w-5 h-5 text-[#D97706]" />
                  <span>Nhiệm vụ thưởng giờ dùng máy</span>
                </h3>
                <p className="text-[13.5px] text-[#475569] mt-0.5">
                  Giao việc nhà hoặc bài học cho con. Khi con báo hoàn thành và bạn bấm duyệt, hệ thống tự cộng thêm phút thưởng vào hạn mức hôm nay (và tự mở khóa nếu hết giờ).
                </p>
              </div>

              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const cleanedTitle = taskTitleInput.trim();
                  const parsedReward = Number.parseInt(taskRewardInput, 10);
                  if (!cleanedTitle) {
                    setTaskFormError('Vui lòng nhập tên nhiệm vụ.');
                    return;
                  }
                  if (!Number.isInteger(parsedReward) || parsedReward < 1 || parsedReward > 240) {
                    setTaskFormError('Phút thưởng hợp lệ từ 1 đến 240 phút.');
                    return;
                  }
                  setTaskFormError(null);
                  const ok = await onCreateTask({
                    title: cleanedTitle,
                    description: taskDescInput.trim(),
                    rewardMinutes: parsedReward,
                  });
                  if (ok !== false) {
                    setTaskTitleInput('');
                    setTaskDescInput('');
                    setTaskRewardInput('15');
                  }
                }}
                className="bg-white rounded-2xl border border-[#DFEAEE] p-5 space-y-3.5 shadow-[0_2px_10px_rgba(16,42,67,0.03)]"
              >
                <div className="grid grid-cols-1 sm:grid-cols-[1fr_140px] gap-3">
                  <div>
                    <label
                      htmlFor="task-title-input"
                      className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                    >
                      Tên nhiệm vụ
                    </label>
                    <input
                      id="task-title-input"
                      type="text"
                      maxLength={120}
                      value={taskTitleInput}
                      onChange={(e) => setTaskTitleInput(e.target.value)}
                      placeholder="Ví dụ: Hoàn thành 5 bài Toán nâng cao / Dọn bàn học"
                      className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="task-reward-input"
                      className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                    >
                      Thưởng (phút)
                    </label>
                    <input
                      id="task-reward-input"
                      type="number"
                      min={1}
                      max={240}
                      value={taskRewardInput}
                      onChange={(e) => setTaskRewardInput(e.target.value)}
                      className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] font-bold text-[#102A43] tabular-nums focus:outline-none focus:border-[#0F766E]"
                    />
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {[10, 15, 30, 45].map((mins) => (
                      <button
                        key={`rw-${mins}`}
                        type="button"
                        onClick={() => setTaskRewardInput(String(mins))}
                        className={`px-2.5 py-1 rounded-lg text-[11.5px] font-semibold border cursor-pointer ${
                          taskRewardInput === String(mins)
                            ? 'bg-[#FEF3C7] border-[#F59E0B] text-[#B45309]'
                            : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#475569]'
                        }`}
                      >
                        +{mins} phút
                      </button>
                    ))}
                  </div>
                  <button
                    type="submit"
                    disabled={pendingActionKey === 'create-task'}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13px] font-semibold cursor-pointer disabled:opacity-60"
                  >
                    <Plus className="w-4 h-4" />
                    <span>Giao nhiệm vụ</span>
                  </button>
                </div>
                <input
                  type="text"
                  maxLength={240}
                  value={taskDescInput}
                  onChange={(e) => setTaskDescInput(e.target.value)}
                  placeholder="Mô tả chi tiết hướng dẫn cho con (tùy chọn)..."
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13px] text-[#475569] focus:outline-none focus:border-[#0F766E]"
                />
                {taskFormError && (
                  <div className="text-[12.5px] font-medium text-[#BE123C]">
                    {taskFormError}
                  </div>
                )}
              </form>

              <div className="space-y-2.5">
                {tasks.length === 0 ? (
                  <div className="bg-white rounded-2xl border border-dashed border-[#CBD5E1] p-6 text-center text-[13.5px] text-[#64748B]">
                    Chưa có nhiệm vụ thưởng giờ nào. Hãy tạo nhiệm vụ ở trên để khuyến khích con hoàn thành mục tiêu học tập.
                  </div>
                ) : (
                  tasks.map((task) => (
                    <div
                      key={task.id}
                      className={`rounded-2xl border p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                        task.status === 'submitted'
                          ? 'bg-[#FFFBEB] border-[#FCD34D]'
                          : 'bg-white border-[#DFEAEE]'
                      }`}
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-display font-bold text-[15px] text-[#102A43]">
                            {task.title}
                          </span>
                          <span className="px-2 py-0.5 rounded-md bg-[#FEF3C7] text-[#B45309] text-[11.5px] font-bold tabular-nums">
                            +{task.rewardMinutes} phút
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded-full text-[11px] font-bold ${
                              task.status === 'approved'
                                ? 'bg-[#D1FAE5] text-[#065F46]'
                                : task.status === 'submitted'
                                ? 'bg-[#FEF3C7] text-[#B45309]'
                                : task.status === 'rejected'
                                ? 'bg-[#FFE4E6] text-[#BE123C]'
                                : 'bg-[#E2E8F0] text-[#475569]'
                            }`}
                          >
                            {task.status === 'approved'
                              ? 'Đã duyệt & cộng giờ'
                              : task.status === 'submitted'
                              ? 'Con báo xong — chờ duyệt'
                              : task.status === 'rejected'
                              ? 'Cần làm thêm'
                              : 'Đang giao cho con'}
                          </span>
                        </div>
                        {task.description && (
                          <p className="text-[12.5px] text-[#475569]">
                            {task.description}
                          </p>
                        )}
                        {task.childNote && (
                          <p className="text-[12.5px] text-[#0F766E] italic">
                            Ghi chú của con: “{task.childNote}”
                          </p>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-2 shrink-0 self-end sm:self-center">
                        {task.status !== 'approved' && (
                          <>
                            <button
                              type="button"
                              disabled={pendingActionKey === `task-${task.id}`}
                              onClick={() => onReviewTask(task.id, 'approved')}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#059669] hover:bg-[#047857] text-white text-[12.5px] font-semibold cursor-pointer disabled:opacity-60"
                            >
                              <Check className="w-3.5 h-3.5" />
                              <span>Duyệt &amp; +{task.rewardMinutes}p</span>
                            </button>
                            {task.status === 'submitted' && (
                              <button
                                type="button"
                                disabled={pendingActionKey === `task-${task.id}`}
                                onClick={() => onReviewTask(task.id, 'rejected')}
                                className="px-3 py-1.5 rounded-xl border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[12.5px] font-semibold text-[#475569] cursor-pointer disabled:opacity-60"
                              >
                                Nhắc làm lại
                              </button>
                            )}
                          </>
                        )}
                        <button
                          type="button"
                          disabled={pendingActionKey === `task-del-${task.id}`}
                          onClick={() => onDeleteTask(task.id)}
                          className="p-2 rounded-xl border border-[#FECDD3] text-[#BE123C] hover:bg-[#FFF1F2] cursor-pointer disabled:opacity-60"
                          aria-label={`Xóa nhiệm vụ ${task.title}`}
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>
        )}

        {activeTab === 'remote' && (
          <section className="space-y-4">
            <div>
              <h2 className="font-display text-2xl font-bold text-[#102A43] tracking-tight">
                Điều khiển từ xa
              </h2>
              <p className="text-[14px] text-[#475569] mt-1 max-w-3xl leading-relaxed">
                Gửi lệnh tới máy của con từ bất cứ đâu.{' '}
                <strong className="font-semibold text-[#102A43]">
                  Mọi lệnh đều hiển thị thông báo công khai cho con
                </strong>{' '}
                — không có điều khiển lén.
              </p>
            </div>

            {(lockedByParent || quotaLocked || lastRemoteCommand?.type === 'lock_now') && (
              <div
                role="status"
                className="rounded-2xl bg-[#FFF1F2] border border-[#FECDD3] px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <span className="w-9 h-9 rounded-xl bg-[#FFE4E6] text-[#BE123C] flex items-center justify-center shrink-0 mt-0.5">
                    <Lock className="w-4 h-4" />
                  </span>
                  <div>
                    <div className="font-display font-bold text-[14.5px] text-[#881337]">
                      {quotaLocked && !lockedByParent
                        ? `Máy Bé ${displayChildName} đang tự động khóa vì hết hạn mức hôm nay`
                        : `Máy Bé ${displayChildName} đang ở trạng thái khóa từ xa`}
                    </div>
                    <p className="text-[12.5px] text-[#9F1239] mt-0.5">
                      Bấm “Mở khóa máy” bất cứ lúc nào để gỡ khóa ngay lập tức cho con dùng tiếp.
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0 self-start sm:self-center">
                  {quotaLocked && (
                    <button
                      type="button"
                      disabled={pendingActionKey === 'remote-add_minutes_15'}
                      onClick={() => handleRemoteClick('add_minutes_15')}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#0284C7] hover:bg-[#0369A1] text-white text-[13px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                    >
                      {pendingActionKey === 'remote-add_minutes_15' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <PlusCircle className="w-3.5 h-3.5" />
                      )}
                      <span>+15 phút khẩn</span>
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={pendingActionKey === 'remote-unlock'}
                    onClick={() => handleRemoteClick('unlock')}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#059669] hover:bg-[#047857] text-white text-[13px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                  >
                    {pendingActionKey === 'remote-unlock' ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Unlock className="w-3.5 h-3.5" />
                    )}
                    <span>Mở khóa máy ngay</span>
                  </button>
                </div>
              </div>
            )}

            <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 space-y-3.5 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
              <div className="rounded-xl border border-[#BAE6FD] bg-[#F0F9FF]/70 p-4 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3.5 min-w-0">
                  <RemoteIconTile type="add_minutes_15" />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-display font-bold text-[15px] text-[#102A43]">
                        Cộng thêm 15 phút (Lệnh khẩn)
                      </span>
                      <span className="px-2 py-0.5 rounded-full bg-[#E0F2FE] text-[#0369A1] text-[11px] font-bold">
                        Tức thì &lt; 5 giây
                      </span>
                    </div>
                    <div className="text-[13px] text-[#475569]">
                      Cộng ngay +15 phút vào hạn mức hôm nay (tự mở khóa nếu vừa hết giờ) để con làm nốt bài.
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={pendingActionKey === 'remote-add_minutes_15'}
                  onClick={() => handleRemoteClick('add_minutes_15')}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0284C7] hover:bg-[#0369A1] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shrink-0 disabled:opacity-60"
                >
                  {pendingActionKey === 'remote-add_minutes_15' ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <PlusCircle className="w-3.5 h-3.5" />
                  )}
                  <span>Cộng +15 phút</span>
                </button>
              </div>

              <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3.5 min-w-0">
                  <RemoteIconTile type="break_15" />
                  <div className="min-w-0">
                    <div className="font-display font-bold text-[15px] text-[#102A43]">
                      Cho nghỉ 15 phút
                    </div>
                    <div className="text-[13px] text-[#475569]">
                      Tạm dừng đồng hồ giới hạn để con nghỉ ngơi.
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={pendingActionKey === 'remote-break_15'}
                  onClick={() => handleRemoteClick('break_15')}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shrink-0 disabled:opacity-60"
                >
                  {pendingActionKey === 'remote-break_15' && (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  )}
                  <span>Gửi</span>
                </button>
              </div>

              <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3.5 min-w-0">
                  <RemoteIconTile type="pause_today" />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-display font-bold text-[15px] text-[#102A43]">
                        Tạm dừng giới hạn hôm nay
                      </span>
                      {limitPausedToday && (
                        <span className="px-2 py-0.5 rounded-md bg-[#FEF3C7] text-[#B45309] text-[11px] font-bold">
                          Đang tạm dừng
                        </span>
                      )}
                    </div>
                    <div className="text-[13px] text-[#475569]">
                      Bỏ giới hạn thời gian cho riêng hôm nay (ví dụ ngày nghỉ).
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={pendingActionKey === 'remote-pause_today'}
                  onClick={() => handleRemoteClick('pause_today')}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#D97706] hover:bg-[#B45309] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shrink-0 disabled:opacity-60"
                >
                  {pendingActionKey === 'remote-pause_today' && (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  )}
                  <span>Gửi</span>
                </button>
              </div>

              <div
                className={`rounded-xl border p-4 flex items-center justify-between gap-4 transition-colors ${
                  limitPausedToday
                    ? 'border-[#5EEAD4] bg-[#F0FDFA]/80'
                    : 'border-[#E2E8F0] bg-[#F8FAFC]'
                }`}
              >
                <div className="flex items-center gap-3.5 min-w-0">
                  <RemoteIconTile type="resume_today" />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-display font-bold text-[15px] text-[#102A43]">
                        Bật giới hạn hôm nay
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-md text-[11px] font-bold ${
                          limitPausedToday
                            ? 'bg-[#FEF3C7] text-[#B45309]'
                            : 'bg-[#CCFBF1] text-[#0F766E]'
                        }`}
                      >
                        {limitPausedToday ? 'Đang tắt' : 'Đang bật'}
                      </span>
                    </div>
                    <div className="text-[13px] text-[#475569]">
                      Áp dụng lại giới hạn thời gian &amp; khung giờ hôm nay (tự động bật lại khi mở khóa nếu hôm nay vẫn còn thời gian).
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={pendingActionKey === 'remote-resume_today'}
                  onClick={() => handleRemoteClick('resume_today')}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shrink-0 disabled:opacity-60"
                >
                  {pendingActionKey === 'remote-resume_today' && (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  )}
                  <span>Bật giới hạn</span>
                </button>
              </div>

              <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3.5 min-w-0">
                  <RemoteIconTile type="lock_now" />
                  <div className="min-w-0">
                    <div className="font-display font-bold text-[15px] text-[#102A43]">
                      Khóa máy ngay
                    </div>
                    <div className="text-[13px] text-[#475569]">
                      Khóa màn hình sau khi nhắc con lưu việc đang làm.{' '}
                      <strong className="font-semibold text-[#065F46]">
                        {LOCK_EMERGENCY_NOTICE}
                      </strong>
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={pendingActionKey === 'remote-lock_now'}
                  onClick={() => handleRemoteClick('lock_now')}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#E11D48] hover:bg-[#BE123C] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shrink-0 disabled:opacity-60"
                >
                  {pendingActionKey === 'remote-lock_now' && (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  )}
                  <span>Gửi</span>
                </button>
              </div>

              <div
                className={`rounded-xl border p-4 flex items-center justify-between gap-4 transition-colors ${
                  lockedByParent || quotaLocked || lastRemoteCommand?.type === 'lock_now'
                    ? 'border-[#34D399] bg-[#ECFDF5]/70'
                    : 'border-[#E2E8F0] bg-[#F8FAFC]'
                }`}
              >
                <div className="flex items-center gap-3.5 min-w-0">
                  <RemoteIconTile type="unlock" />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-display font-bold text-[15px] text-[#102A43]">
                        Mở khóa máy
                      </span>
                      {(lockedByParent ||
                        quotaLocked ||
                        lastRemoteCommand?.type === 'lock_now') && (
                        <span className="px-2 py-0.5 rounded-full bg-[#FFE4E6] text-[#BE123C] text-[11px] font-bold">
                          Đang bị khóa
                        </span>
                      )}
                    </div>
                    <div className="text-[13px] text-[#475569]">
                      Mở khóa màn hình từ xa ngay lập tức để con tiếp tục học tập và hiển thị thông báo công khai cho con.
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={pendingActionKey === 'remote-unlock'}
                  onClick={() => handleRemoteClick('unlock')}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-[#059669] hover:bg-[#047857] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shrink-0 disabled:opacity-60"
                >
                  {pendingActionKey === 'remote-unlock' && (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  )}
                  <span>Mở khóa</span>
                </button>
              </div>
            </div>

            <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-4 py-3 flex items-start gap-2.5 text-[13px] text-[#065F46]">
              <PhoneCall className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" />
              <span>
                <strong className="font-semibold">Bảo toàn liên lạc khẩn cấp:</strong>{' '}
                {LOCK_EMERGENCY_NOTICE}
              </span>
            </div>

            <div className="rounded-xl bg-[#F0FDFA] border border-[#CCFBF1] px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-[13px] text-[#115E59]">
              <span>
                📡 Trạng thái:{' '}
                <strong className="font-semibold text-[#102A43]">
                  {deviceInfo.online ? 'Agent online' : 'Agent offline'}
                </strong>
                {' · '}
                <strong
                  className={`font-semibold ${
                    lockedByParent || quotaLocked || lastRemoteCommand?.type === 'lock_now'
                      ? 'text-[#BE123C]'
                      : 'text-[#059669]'
                  }`}
                >
                  {quotaLocked && !lockedByParent
                    ? 'Đang khóa do hết hạn mức'
                    : lockedByParent || lastRemoteCommand?.type === 'lock_now'
                    ? 'Đang khóa từ xa'
                    : 'Đang mở'}
                </strong>
                {' · '}
                Giới hạn hôm nay:{' '}
                <strong className="font-semibold text-[#102A43]">
                  {limitPausedToday ? 'Đang tạm dừng' : 'Đang bật'}
                </strong>
                , đồng bộ lần cuối {deviceInfo.lastSyncedText}. Khi mất mạng,
                máy vẫn áp đúng quy tắc đã lưu.
              </span>
              {lastRemoteCommand && (
                <span className="text-[12.5px] font-semibold text-[#0F766E]">
                  Lệnh gần nhất: {lastRemoteCommand.title} ({lastRemoteCommand.sentAt})
                </span>
              )}
            </div>
          </section>
        )}

        {activeTab === 'profile' && (
          <section className="space-y-5">
            <div>
              <h2 className="font-display text-2xl font-bold text-[#102A43] tracking-tight">
                Hồ sơ &amp; Quy tắc theo độ tuổi
              </h2>
              <p className="text-[14px] text-[#475569] mt-1 max-w-3xl leading-relaxed">
                Cập nhật thông tin hồ sơ của con và chọn mức kiểm soát{' '}
                <strong className="font-semibold text-[#102A43]">
                  nới dần khi con lớn lên
                </strong>
                . Mọi thay đổi đều được ghi nhật ký minh bạch và gửi sang máy trẻ để con xem và đồng thuận một lần.
              </p>
            </div>

            {/* Card 1: Chỉnh sửa thông tin hồ sơ trẻ & thiết bị */}
            <form
              onSubmit={handleSaveProfileSubmit}
              className="bg-white rounded-2xl border border-[#DFEAEE] p-5 space-y-4 shadow-[0_2px_10px_rgba(16,42,67,0.03)]"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <span className="w-8 h-8 rounded-xl bg-[#CCFBF1] text-[#0F766E] flex items-center justify-center shrink-0">
                    <Pencil className="w-4 h-4" />
                  </span>
                  <div>
                    <h3 className="font-display font-bold text-[15.5px] text-[#102A43]">
                      Thông tin hồ sơ trẻ &amp; thiết bị
                    </h3>
                    <p className="text-[12.5px] text-[#64748B]">
                      Chỉnh sửa tên, tuổi hoặc tên máy tính — thay đổi sẽ đồng bộ ngay xuống OGK-Agent.
                    </p>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                <div>
                  <label
                    htmlFor="profile-child-name"
                    className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                  >
                    Tên gọi của con
                  </label>
                  <input
                    id="profile-child-name"
                    type="text"
                    maxLength={80}
                    value={childNameInput}
                    onChange={(e) => setChildNameInput(e.target.value)}
                    placeholder="Ví dụ: An"
                    className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:ring-2 focus:ring-[#0F766E]/25 focus:border-[#0F766E]"
                  />
                </div>
                <div>
                  <label
                    htmlFor="profile-child-age"
                    className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                  >
                    Độ tuổi (3–18 tuổi)
                  </label>
                  <input
                    id="profile-child-age"
                    type="number"
                    min={3}
                    max={18}
                    value={childAgeInput}
                    onChange={(e) => setChildAgeInput(e.target.value)}
                    className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] tabular-nums focus:outline-none focus:ring-2 focus:ring-[#0F766E]/25 focus:border-[#0F766E]"
                  />
                </div>
                <div>
                  <label
                    htmlFor="profile-device-name"
                    className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                  >
                    Tên thiết bị
                  </label>
                  <input
                    id="profile-device-name"
                    type="text"
                    maxLength={120}
                    value={deviceNameInput}
                    onChange={(e) => setDeviceNameInput(e.target.value)}
                    placeholder="Ví dụ: PC-Hoc-Tap"
                    className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:ring-2 focus:ring-[#0F766E]/25 focus:border-[#0F766E]"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="profile-change-note"
                  className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                >
                  Lời nhắn / ghi chú kèm theo cho con (tùy chọn — dùng chung khi lưu hồ sơ hoặc đổi chế độ)
                </label>
                <input
                  id="profile-change-note"
                  type="text"
                  maxLength={240}
                  value={profileNoteInput}
                  onChange={(e) => setProfileNoteInput(e.target.value)}
                  placeholder="Ví dụ: Con đã lớn hơn nên bố mẹ điều chỉnh lại tuổi và nới giới hạn học tập nhé."
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:ring-2 focus:ring-[#0F766E]/25 focus:border-[#0F766E]"
                />
              </div>

              {profileValidationError && (
                <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-3.5 py-2 text-[12.5px] font-medium text-[#BE123C]">
                  {profileValidationError}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <span className="text-[12px] text-[#64748B]">
                  Lưu thay đổi sẽ tự động ghi vào nhật ký và hiển thị yêu cầu con đồng thuận một lần trên máy trẻ.
                </span>
                <button
                  type="submit"
                  disabled={pendingActionKey === 'device-profile'}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shadow-xs disabled:opacity-60"
                >
                  {pendingActionKey === 'device-profile' && (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  )}
                  <span>Lưu thông tin hồ sơ</span>
                </button>
              </div>
            </form>

            {/* Card 2: Chế độ quản lý theo độ tuổi (Mặc định) */}
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="font-display text-[13px] font-bold tracking-wide text-[#102A43] uppercase">
                    Chế độ quản lý theo độ tuổi (Mặc định)
                  </h3>
                  <p className="text-[12.5px] text-[#64748B]">
                    Chọn một mức độ tuổi bên dưới rồi tùy chỉnh trực tiếp nội dung chính sách và hạn mức ngày thường / cuối tuần.
                  </p>
                </div>
                <span className="text-[12px] font-semibold text-[#0F766E]">
                  Bấm thẻ để chuyển chế độ &amp; chỉnh sửa
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {ageProfiles.map((tier, idx) => {
                  const isSelected = selectedAgeTier === tier.id;
                  const badgeColor =
                    idx === 0
                      ? 'bg-[#FEF3C7] text-[#B45309]'
                      : idx === 1
                      ? 'bg-[#CCFBF1] text-[#0F766E]'
                      : 'bg-[#E0F2FE] text-[#0369A1]';
                  const wdLimit =
                    tier.weekdayLimitMinutes ?? tier.dailyLimitMinutes;
                  const weLimit =
                    tier.weekendLimitMinutes ?? tier.dailyLimitMinutes;

                  return (
                    <button
                      key={tier.id}
                      type="button"
                      disabled={pendingActionKey === `tier-${tier.id}`}
                      onClick={async () => {
                        const note = profileNoteInput.trim() || undefined;
                        await onSelectAgeTier(tier.id, note);
                        if (note) setProfileNoteInput('');
                      }}
                      className={`text-left rounded-2xl p-5 transition-all cursor-pointer border-2 disabled:opacity-70 flex flex-col justify-between ${
                        isSelected
                          ? 'bg-white border-[#0F766E] shadow-[0_8px_20px_-6px_rgba(15,118,110,0.22)]'
                          : 'bg-white border-[#DFEAEE] hover:border-[#99F6E4]'
                      }`}
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className={`px-2.5 py-0.5 rounded-md text-[12px] font-bold ${badgeColor}`}
                          >
                            {tier.ageRange}
                          </span>
                          {pendingActionKey === `tier-${tier.id}` ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin text-[#0F766E]" />
                          ) : isSelected ? (
                            <span className="text-[11.5px] font-bold text-[#0F766E]">
                              Đang áp dụng
                            </span>
                          ) : null}
                        </div>
                        <div className="font-display text-lg font-bold text-[#102A43] mt-2.5 mb-2">
                          {tier.title}
                        </div>
                        <div className="mb-3 rounded-lg bg-[#F8FAFC] border border-[#E2E8F0] px-2.5 py-1.5 text-[11.5px] font-semibold text-[#334155] tabular-nums">
                          Ngày thường: {wdLimit}p · Cuối tuần: {weLimit}p
                        </div>
                        <ul className="space-y-1.5 text-[13.5px] text-[#475569]">
                          {tier.bullets.map((bullet, bIdx) => (
                            <li
                              key={`${tier.id}-b-${bIdx}`}
                              className="flex items-start gap-2"
                            >
                              <span className="text-[#0D9488] mt-0.5">•</span>
                              <span>{bullet}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Editor for Actual Policy Content & Weekday/Weekend Daily Quotas */}
              {activeTierProfile && (
                <form
                  onSubmit={handleSaveAgePolicySubmit}
                  className="bg-white rounded-2xl border-2 border-[#CCFBF1] p-5 space-y-4 shadow-[0_2px_12px_rgba(15,118,110,0.06)]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-[#EEF3F6]">
                    <div>
                      <h4 className="font-display font-bold text-[15.5px] text-[#102A43]">
                        Chỉnh sửa nội dung chính sách &amp; hạn mức theo ngày ({activeTierProfile.ageRange})
                      </h4>
                      <p className="text-[12.5px] text-[#64748B]">
                        Thay đổi chính sách thực tế áp dụng và giới hạn phút dùng máy riêng cho ngày thường (T2–T6) và cuối tuần (T7–CN). Hết giờ hệ thống tự khóa đúng hạn.
                      </p>
                    </div>
                    <span className="px-2.5 py-1 rounded-lg bg-[#F0FDFA] border border-[#99F6E4] text-[#0F766E] text-[12px] font-semibold tabular-nums">
                      Đã dùng hôm nay: {usedMinutesToday}p / {dailyLimitMinutes}p
                    </span>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div>
                      <label
                        htmlFor="policy-title-input"
                        className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                      >
                        Tên chế độ quản lý
                      </label>
                      <input
                        id="policy-title-input"
                        type="text"
                        maxLength={60}
                        value={policyTitleInput}
                        onChange={(e) => setPolicyTitleInput(e.target.value)}
                        className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] text-[#102A43] focus:outline-none focus:ring-2 focus:ring-[#0F766E]/25 focus:border-[#0F766E]"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor="weekday-limit-input"
                        className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                      >
                        Hạn mức ngày thường (T2–T6, phút)
                      </label>
                      <input
                        id="weekday-limit-input"
                        type="number"
                        min={1}
                        max={720}
                        value={weekdayLimitInput}
                        onChange={(e) => setWeekdayLimitInput(e.target.value)}
                        className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] font-bold text-[#102A43] tabular-nums focus:outline-none focus:ring-2 focus:ring-[#0F766E]/25 focus:border-[#0F766E]"
                      />
                      <div className="flex flex-wrap gap-1.5 mt-1.5">
                        {[3, 60, 90, 120, 180].map((mins) => (
                          <button
                            key={`wd-${mins}`}
                            type="button"
                            onClick={() => setWeekdayLimitInput(String(mins))}
                            className={`px-2 py-0.5 rounded-md text-[11px] font-semibold border cursor-pointer transition-colors tabular-nums ${
                              weekdayLimitInput === String(mins)
                                ? 'bg-[#0F766E] border-[#0F766E] text-white'
                                : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#475569] hover:border-[#0F766E]'
                            }`}
                          >
                            {mins === 3 ? '3p (Test)' : `${mins}p`}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div>
                      <label
                        htmlFor="weekend-limit-input"
                        className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                      >
                        Hạn mức cuối tuần (T7–CN, phút)
                      </label>
                      <input
                        id="weekend-limit-input"
                        type="number"
                        min={1}
                        max={720}
                        value={weekendLimitInput}
                        onChange={(e) => setWeekendLimitInput(e.target.value)}
                        className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13.5px] font-bold text-[#102A43] tabular-nums focus:outline-none focus:ring-2 focus:ring-[#0F766E]/25 focus:border-[#0F766E]"
                      />
                      <div className="flex flex-wrap gap-1.5 mt-1.5">
                        {[3, 90, 120, 180, 240].map((mins) => (
                          <button
                            key={`we-${mins}`}
                            type="button"
                            onClick={() => setWeekendLimitInput(String(mins))}
                            className={`px-2 py-0.5 rounded-md text-[11px] font-semibold border cursor-pointer transition-colors tabular-nums ${
                              weekendLimitInput === String(mins)
                                ? 'bg-[#0F766E] border-[#0F766E] text-white'
                                : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#475569] hover:border-[#0F766E]'
                            }`}
                          >
                            {mins === 3 ? '3p (Test)' : `${mins}p`}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="policy-bullets-textarea"
                      className="block text-[12.5px] font-semibold text-[#102A43] mb-1"
                    >
                      Nội dung chính sách thực tế áp dụng (mỗi gạch đầu dòng 1 mục — hiển thị trên máy con &amp; nhật ký đồng thuận)
                    </label>
                    <textarea
                      id="policy-bullets-textarea"
                      rows={4}
                      value={policyBulletsInput}
                      onChange={(e) => setPolicyBulletsInput(e.target.value)}
                      placeholder={'Chỉ app học tập\nKhông game trong tuần\n90 phút/ngày thường'}
                      className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] leading-relaxed focus:outline-none focus:ring-2 focus:ring-[#0F766E]/25 focus:border-[#0F766E]"
                    />
                  </div>

                  <label className="flex items-start gap-2.5 text-[12.5px] text-[#334155] cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={resetUsageTodayInput}
                      onChange={(e) => setResetUsageTodayInput(e.target.checked)}
                      className="mt-0.5 rounded border-[#CBD5E1] text-[#0F766E] focus:ring-[#0F766E]"
                    />
                    <span>
                      Đặt lại thời gian đã dùng hôm nay về <strong className="font-semibold text-[#102A43]">0 phút</strong> khi áp dụng (hữu ích khi đặt quota 3 phút để kiểm tra hệ thống tự khóa đúng hạn)
                    </span>
                  </label>

                  {policyEditorError && (
                    <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-3.5 py-2 text-[12.5px] font-medium text-[#BE123C]">
                      {policyEditorError}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                    <button
                      type="button"
                      disabled={pendingActionKey === `tier-${selectedAgeTier}`}
                      onClick={() =>
                        onSelectAgeTier({
                          ageTier: selectedAgeTier,
                          resetToDefault: true,
                          note: profileNoteInput.trim() || undefined,
                        })
                      }
                      className="px-3.5 py-2 rounded-xl border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[#475569] text-[13px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                    >
                      Khôi phục mặc định độ tuổi
                    </button>

                    <button
                      type="submit"
                      disabled={pendingActionKey === `tier-${selectedAgeTier}`}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold transition-colors cursor-pointer shadow-xs disabled:opacity-60"
                    >
                      {pendingActionKey === `tier-${selectedAgeTier}` && (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      )}
                      <span>Áp dụng chính sách &amp; hạn mức</span>
                    </button>
                  </div>
                </form>
              )}
            </div>

            {/* Card 3: Trạng thái đồng thuận của con */}
            {deviceInfo.consentPending ? (
              <div className="bg-gradient-to-r from-[#FFFBEB] to-[#FFFFFF] rounded-2xl border border-[#FCD34D] p-5 flex items-start gap-4 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
                <div className="w-10 h-10 rounded-xl bg-[#D97706] text-white flex items-center justify-center shrink-0 mt-0.5 shadow-xs">
                  <Clock className="w-5 h-5" />
                </div>
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="font-display font-bold text-[15.5px] text-[#78350F]">
                      Chờ Bé {displayChildName} đồng thuận một lần cho thay đổi mới
                    </h3>
                    <span className="px-2.5 py-0.5 rounded-full bg-[#FEF3C7] text-[#B45309] text-[11.5px] font-bold">
                      Đang chờ con xác nhận
                    </span>
                  </div>
                  {deviceInfo.consentChangeSummary && (
                    <p className="text-[13.5px] font-medium text-[#92400E]">
                      Nội dung cập nhật: {deviceInfo.consentChangeSummary}
                    </p>
                  )}
                  <p className="text-[13px] text-[#78350F]/85 leading-relaxed">
                    Máy của con đã nhận thay đổi ngay lập tức và đang hiển thị hộp xác nhận 1 lần. Khi con bấm “Con đồng thuận &amp; đã hiểu”, trạng thái tại đây sẽ tự động cập nhật.
                  </p>
                </div>
              </div>
            ) : (
              <div className="bg-gradient-to-r from-[#F0FDFA] to-[#FFFFFF] rounded-2xl border border-[#99F6E4] p-5 flex items-start gap-4 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
                <div className="w-10 h-10 rounded-xl bg-[#0D9488] text-white flex items-center justify-center shrink-0 mt-0.5 shadow-xs">
                  <Check className="w-5 h-5 stroke-[2.8]" />
                </div>
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="font-display font-bold text-[15.5px] text-[#102A43]">
                      Đồng thuận đã ghi nhận
                    </h3>
                    <span className="px-2.5 py-0.5 rounded-full bg-[#D1FAE5] text-[#065F46] text-[11.5px] font-bold">
                      Đã đồng thuận
                    </span>
                  </div>
                  <p className="text-[13.5px] text-[#475569] leading-relaxed">
                    Bé {displayChildName} đã được giải thích quy tắc và bấm đồng thuận vào{' '}
                    <strong className="font-semibold text-[#102A43]">
                      {deviceInfo.consentAcknowledgedAt ||
                        deviceInfo.consentDate ||
                        'ngày ghép đôi'}
                    </strong>
                    .
                  </p>
                  {deviceInfo.consentChangeSummary && (
                    <p className="text-[12.5px] text-[#0F766E]">
                      Thay đổi đã đồng thuận gần nhất: {deviceInfo.consentChangeSummary}
                    </p>
                  )}
                </div>
              </div>
            )}

            {/* Card 4: Nhật ký thay đổi hồ sơ & chế độ */}
            <div className="bg-white rounded-2xl border border-[#DFEAEE] p-5 space-y-4 shadow-[0_2px_10px_rgba(16,42,67,0.03)]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="font-display font-bold text-[15.5px] text-[#102A43]">
                    Nhật ký thay đổi hồ sơ &amp; chế độ
                  </h3>
                  <p className="text-[12.5px] text-[#64748B]">
                    Lịch sử minh bạch giữa phụ huynh và con — hiển thị giống nhau trên cả hai máy.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={isRefreshingLogs}
                  onClick={handleRefreshLogsClick}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#F8FAFC] hover:bg-[#F1F5F9] border border-[#CBD5E1] text-[#334155] text-[12.5px] font-semibold transition-colors cursor-pointer disabled:opacity-60"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${isRefreshingLogs ? 'animate-spin' : ''}`}
                  />
                  <span>Làm mới</span>
                </button>
              </div>

              {auditLogs.length === 0 ? (
                <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-4 py-6 text-center text-[13px] text-[#64748B]">
                  Chưa có bản ghi thay đổi nào. Khi phụ huynh chỉnh sửa hồ sơ, đổi độ tuổi hoặc con bấm đồng thuận, nhật ký sẽ hiển thị tại đây.
                </div>
              ) : (
                <div className="divide-y divide-[#EEF3F6] border border-[#E2E8F0] rounded-xl overflow-hidden">
                  {auditLogs.slice(0, 30).map((entry) => {
                    const isChildActor = entry.actor === 'child';
                    const isConsentAction =
                      entry.action === 'child_consent_acknowledged';
                    const entryNote =
                      typeof entry.details?.note === 'string' &&
                      entry.details.note.trim()
                        ? entry.details.note.trim()
                        : null;
                    return (
                      <div
                        key={entry.id}
                        className="px-4 py-3 bg-white hover:bg-[#FAFDFE] flex flex-col sm:flex-row sm:items-start justify-between gap-2"
                      >
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`px-2 py-0.5 rounded-md text-[11px] font-bold ${
                                isChildActor || isConsentAction
                                  ? 'bg-[#D1FAE5] text-[#065F46]'
                                  : 'bg-[#E0F2FE] text-[#0369A1]'
                              }`}
                            >
                              {isChildActor
                                ? `Bé ${displayChildName}`
                                : 'Phụ huynh'}
                            </span>
                            {entry.actorIp && (
                              <span className="px-1.5 py-0.5 rounded bg-[#F1F5F9] text-[#475569] text-[10.5px] font-mono-num">
                                IP: {entry.actorIp}
                              </span>
                            )}
                            <span className="text-[13.5px] font-semibold text-[#102A43]">
                              {entry.summary || entry.action}
                            </span>
                          </div>
                          {(entry.oldValue != null || entry.newValue != null) && (
                            <div className="text-[11.5px] text-[#475569] font-mono-num bg-[#F8FAFC] border border-[#E2E8F0] rounded-lg px-2.5 py-1 inline-block max-w-full overflow-x-auto">
                              {entry.oldValue != null && (
                                <span className="text-[#BE123C]">
                                  Cũ: {JSON.stringify(entry.oldValue)}
                                </span>
                              )}
                              {entry.oldValue != null && entry.newValue != null && (
                                <span className="mx-1.5 text-[#64748B]">→</span>
                              )}
                              {entry.newValue != null && (
                                <span className="text-[#065F46]">
                                  Mới: {JSON.stringify(entry.newValue)}
                                </span>
                              )}
                            </div>
                          )}
                          {entryNote && (
                            <p className="text-[12.5px] text-[#475569] italic">
                              Ghi chú: “{entryNote}”
                            </p>
                          )}
                        </div>
                        <span className="text-[11.5px] font-medium text-[#64748B] shrink-0 tabular-nums">
                          {entry.timestampLabel ||
                            new Date(entry.createdAt).toLocaleString('vi-VN')}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </section>
        )}
          </>
        )}
      </main>

      {/* Modal: Nhập lý do & thời gian khi chặn ứng dụng */}
      {appBlockTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="app-block-modal-title"
        >
          <div className="w-full max-w-lg rounded-2xl bg-white border border-[#DFEAEE] shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#EEF3F6] bg-[#FAFDFE]">
              <div className="flex items-center gap-3 min-w-0">
                <AppIconTile type={appBlockTarget.iconType} size="sm" />
                <div className="min-w-0">
                  <h3
                    id="app-block-modal-title"
                    className="font-display font-bold text-[16px] text-[#102A43] truncate"
                  >
                    {appBlockTarget.enabled
                      ? `Chặn ứng dụng: ${appBlockTarget.name}`
                      : `Cập nhật lý do chặn: ${appBlockTarget.name}`}
                  </h3>
                  <p className="text-[12px] text-[#64748B]">
                    Lý do và thời gian chặn sẽ hiển thị công khai trên máy của con.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setAppBlockTarget(null)}
                className="p-1.5 rounded-lg text-[#64748B] hover:text-[#102A43] hover:bg-[#F1F5F9] cursor-pointer"
                aria-label="Đóng"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleConfirmAppBlock} className="p-5 space-y-4">
              <div>
                <label className="block text-[13px] font-semibold text-[#102A43] mb-1.5">
                  Lý do hiển thị cho con
                </label>
                <div className="flex flex-wrap gap-1.5 mb-2">
                  {[
                    'Tạm khóa để con tập trung hoàn thành bài tập.',
                    'Đã hết khung giờ giải trí hôm nay.',
                    'Đến giờ nghỉ ngơi / sinh hoạt gia đình.',
                  ].map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setAppReasonInput(preset)}
                      className={`px-2.5 py-1 rounded-lg text-[11.5px] font-medium border transition-colors cursor-pointer ${
                        appReasonInput.trim() === preset
                          ? 'bg-[#CCFBF1] border-[#0F766E] text-[#0F766E]'
                          : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#475569] hover:border-[#94A3B8]'
                      }`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
                <textarea
                  rows={3}
                  value={appReasonInput}
                  onChange={(e) => setAppReasonInput(e.target.value)}
                  maxLength={300}
                  placeholder="Nhập lý do để con hiểu (có giá trị mặc định sẵn)..."
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] focus:outline-none focus:ring-2 focus:ring-[#0F766E]/30 focus:border-[#0F766E]"
                />
              </div>

              <div>
                <label className="block text-[13px] font-semibold text-[#102A43] mb-1.5">
                  Thời gian chặn
                </label>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {(
                    [
                      { id: 'until_parent', label: 'Đến khi bố mẹ mở' },
                      { id: '30m', label: '30 phút' },
                      { id: '60m', label: '1 giờ' },
                      { id: '120m', label: '2 giờ' },
                      { id: 'end_of_day', label: 'Hết hôm nay' },
                      { id: 'custom', label: 'Tùy chỉnh (phút)' },
                    ] as { id: DurationPresetId; label: string }[]
                  ).map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setAppDurationPreset(opt.id)}
                      className={`px-3 py-2 rounded-xl text-[12.5px] font-semibold border text-center transition-colors cursor-pointer ${
                        appDurationPreset === opt.id
                          ? 'bg-[#0F766E] border-[#0F766E] text-white'
                          : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#334155] hover:border-[#94A3B8]'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
                {appDurationPreset === 'custom' && (
                  <div className="mt-2.5 flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={appCustomMinutes}
                      onChange={(e) => setAppCustomMinutes(e.target.value)}
                      className="w-28 rounded-xl border border-[#CBD5E1] px-3 py-2 text-[13.5px] font-semibold text-[#102A43] focus:outline-none focus:ring-2 focus:ring-[#0F766E]/30 focus:border-[#0F766E]"
                    />
                    <span className="text-[13px] text-[#475569]">
                      phút (tối đa 1440 phút)
                    </span>
                  </div>
                )}
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-[#EEF3F6]">
                <button
                  type="button"
                  onClick={() => setAppBlockTarget(null)}
                  className="px-4 py-2 rounded-xl border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[13.5px] font-semibold text-[#475569] cursor-pointer"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-[#E11D48] hover:bg-[#BE123C] text-white text-[13.5px] font-semibold shadow-xs cursor-pointer"
                >
                  Xác nhận chặn &amp; gửi xuống máy con
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Nhập lý do lọc web (Chặn / Hạn chế) */}
      {webReasonTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="web-reason-modal-title"
        >
          <div className="w-full max-w-lg rounded-2xl bg-white border border-[#DFEAEE] shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#EEF3F6] bg-[#FAFDFE]">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span
                    className={`px-2 py-0.5 rounded-md text-[11px] font-bold text-white ${
                      webReasonTarget.policy === 'block'
                        ? 'bg-[#E11D48]'
                        : 'bg-[#D97706]'
                    }`}
                  >
                    {webReasonTarget.policy === 'block' ? 'CHẶN' : 'HẠN CHẾ'}
                  </span>
                  <h3
                    id="web-reason-modal-title"
                    className="font-display font-bold text-[16px] text-[#102A43] truncate"
                  >
                    {webReasonTarget.cat.name}
                  </h3>
                </div>
                <p className="text-[12px] text-[#64748B] mt-0.5">
                  Lý do này sẽ hiển thị trên máy của con trong mục “Lý do app / web đang tạm chặn”.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setWebReasonTarget(null)}
                className="p-1.5 rounded-lg text-[#64748B] hover:text-[#102A43] hover:bg-[#F1F5F9] cursor-pointer"
                aria-label="Đóng"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleConfirmWebReason} className="p-5 space-y-4">
              <div>
                <label className="block text-[13px] font-semibold text-[#102A43] mb-1.5">
                  Lý do áp dụng chính sách web
                </label>
                <div className="flex flex-wrap gap-1.5 mb-2">
                  {[
                    'Nội dung không phù hợp với lứa tuổi của con.',
                    'Tạm chặn để con tập trung hoàn thành bài học.',
                    'Chỉ mở trong khung giờ giải trí gia đình quy định.',
                  ].map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setWebReasonInput(preset)}
                      className={`px-2.5 py-1 rounded-lg text-[11.5px] font-medium border transition-colors cursor-pointer ${
                        webReasonInput.trim() === preset
                          ? 'bg-[#CCFBF1] border-[#0F766E] text-[#0F766E]'
                          : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#475569] hover:border-[#94A3B8]'
                      }`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
                <textarea
                  rows={3}
                  value={webReasonInput}
                  onChange={(e) => setWebReasonInput(e.target.value)}
                  maxLength={300}
                  placeholder="Nhập lý do hiển thị cho con..."
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] focus:outline-none focus:ring-2 focus:ring-[#0F766E]/30 focus:border-[#0F766E]"
                />
              </div>

              <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-3.5 py-2.5 text-[12px] text-[#065F46]">
                Cổng thông tin trường học (*.edu.vn), Tổng đài 111 và các trang cứu hộ khẩn cấp luôn được miễn trừ.
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-[#EEF3F6]">
                <button
                  type="button"
                  onClick={() => setWebReasonTarget(null)}
                  className="px-4 py-2 rounded-xl border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[13.5px] font-semibold text-[#475569] cursor-pointer"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  className={`px-4 py-2 rounded-xl text-white text-[13.5px] font-semibold shadow-xs cursor-pointer ${
                    webReasonTarget.policy === 'block'
                      ? 'bg-[#E11D48] hover:bg-[#BE123C]'
                      : 'bg-[#D97706] hover:bg-[#B45309]'
                  }`}
                >
                  Lưu chính sách &amp; lý do
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Nhập lý do & thời gian khi Khóa máy ngay */}
      {lockModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="lock-modal-title"
        >
          <div className="w-full max-w-lg rounded-2xl bg-white border border-[#DFEAEE] shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#EEF3F6] bg-[#FFF1F2]">
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="w-9 h-9 rounded-xl bg-[#FFE4E6] text-[#BE123C] flex items-center justify-center shrink-0">
                  <Lock className="w-4 h-4" />
                </span>
                <div className="min-w-0">
                  <h3
                    id="lock-modal-title"
                    className="font-display font-bold text-[16px] text-[#881337] truncate"
                  >
                    Khóa máy ngay
                  </h3>
                  <p className="text-[12px] text-[#9F1239]">
                    Gửi kèm lý do và thời gian khóa để hiển thị rõ trên máy con.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setLockModalOpen(false)}
                className="p-1.5 rounded-lg text-[#9F1239] hover:bg-white/70 cursor-pointer"
                aria-label="Đóng"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleConfirmLockNow} className="p-5 space-y-4">
              <div>
                <label className="block text-[13px] font-semibold text-[#102A43] mb-1.5">
                  Lý do khóa máy
                </label>
                <div className="flex flex-wrap gap-1.5 mb-2">
                  {[
                    'Đã đến giờ nghỉ ngơi / hoàn thành việc gia đình.',
                    'Đã đến giờ đi ngủ, con lưu bài đang làm nhé.',
                    'Con nghỉ mắt một lát sau thời gian dùng máy.',
                  ].map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setLockReasonInput(preset)}
                      className={`px-2.5 py-1 rounded-lg text-[11.5px] font-medium border transition-colors cursor-pointer ${
                        lockReasonInput.trim() === preset
                          ? 'bg-[#FFE4E6] border-[#E11D48] text-[#9F1239]'
                          : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#475569] hover:border-[#94A3B8]'
                      }`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
                <textarea
                  rows={2}
                  value={lockReasonInput}
                  onChange={(e) => setLockReasonInput(e.target.value)}
                  maxLength={300}
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2.5 text-[13.5px] text-[#102A43] focus:outline-none focus:ring-2 focus:ring-[#E11D48]/30 focus:border-[#E11D48]"
                />
              </div>

              <div>
                <label className="block text-[13px] font-semibold text-[#102A43] mb-1.5">
                  Thời gian khóa
                </label>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {(
                    [
                      { id: 'until_parent', label: 'Đến khi bố mẹ mở' },
                      { id: '15m', label: '15 phút' },
                      { id: '30m', label: '30 phút' },
                      { id: '60m', label: '1 giờ' },
                      { id: 'end_of_day', label: 'Hết hôm nay' },
                      { id: 'custom', label: 'Tùy chỉnh (phút)' },
                    ] as { id: DurationPresetId; label: string }[]
                  ).map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setLockDurationPreset(opt.id)}
                      className={`px-3 py-2 rounded-xl text-[12.5px] font-semibold border text-center transition-colors cursor-pointer ${
                        lockDurationPreset === opt.id
                          ? 'bg-[#E11D48] border-[#E11D48] text-white'
                          : 'bg-[#F8FAFC] border-[#E2E8F0] text-[#334155] hover:border-[#94A3B8]'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
                {lockDurationPreset === 'custom' && (
                  <div className="mt-2.5 flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      max={1440}
                      value={lockCustomMinutes}
                      onChange={(e) => setLockCustomMinutes(e.target.value)}
                      className="w-28 rounded-xl border border-[#CBD5E1] px-3 py-2 text-[13.5px] font-semibold text-[#102A43] focus:outline-none focus:ring-2 focus:ring-[#E11D48]/30 focus:border-[#E11D48]"
                    />
                    <span className="text-[13px] text-[#475569]">phút</span>
                  </div>
                )}
              </div>

              <div className="rounded-xl bg-[#ECFDF5] border border-[#A7F3D0] px-3.5 py-2.5 flex items-start gap-2 text-[12px] text-[#065F46]">
                <PhoneCall className="w-4 h-4 text-[#059669] shrink-0 mt-0.5" />
                <span>{LOCK_EMERGENCY_NOTICE}</span>
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-[#EEF3F6]">
                <button
                  type="button"
                  onClick={() => setLockModalOpen(false)}
                  className="px-4 py-2 rounded-xl border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[13.5px] font-semibold text-[#475569] cursor-pointer"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-[#E11D48] hover:bg-[#BE123C] text-white text-[13.5px] font-semibold shadow-xs cursor-pointer"
                >
                  Xác nhận khóa máy
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Chỉnh sửa tên tiến trình (.exe) & mã băm SHA-256 chống đổi tên */}
      {appFingerprintTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="app-fingerprint-modal-title"
        >
          <div className="w-full max-w-lg rounded-2xl bg-white border border-[#DFEAEE] shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#EEF3F6] bg-[#FAFDFE]">
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="w-9 h-9 rounded-xl bg-[#EEF2FF] text-[#3730A3] flex items-center justify-center shrink-0">
                  <Fingerprint className="w-4 h-4" />
                </span>
                <div className="min-w-0">
                  <h3
                    id="app-fingerprint-modal-title"
                    className="font-display font-bold text-[16px] text-[#102A43] truncate"
                  >
                    Nhận diện tiến trình &amp; SHA-256: {appFingerprintTarget.name}
                  </h3>
                  <p className="text-[12px] text-[#64748B]">
                    Đối chiếu cả tên tiến trình và mã băm SHA-256 để chặn đúng dù tệp bị đổi tên.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setAppFingerprintTarget(null)}
                className="p-1.5 rounded-lg text-[#64748B] hover:text-[#102A43] hover:bg-[#F1F5F9] cursor-pointer"
                aria-label="Đóng"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleConfirmFingerprint} className="p-5 space-y-4">
              <div>
                <label className="block text-[13px] font-semibold text-[#102A43] mb-1">
                  Tên tiến trình thực thi (phân tách bằng dấu phẩy)
                </label>
                <input
                  type="text"
                  value={exeNamesInput}
                  onChange={(e) => setExeNamesInput(e.target.value)}
                  placeholder="VD: game.exe, puzzle-game.exe"
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[13px] font-mono-num text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                />
              </div>

              <div>
                <div className="flex items-center justify-between gap-2 mb-1">
                  <label className="block text-[13px] font-semibold text-[#102A43]">
                    Danh sách mã băm SHA-256 tệp thực thi (mỗi dòng 1 mã 64-hex)
                  </label>
                  <button
                    type="button"
                    onClick={() =>
                      setSha256HashesInput((prev) => {
                        const sample =
                          'a8b9c0d1e2f30415263748596a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7';
                        return prev.includes(sample)
                          ? prev
                          : prev.trim()
                          ? `${prev.trim()}\n${sample}`
                          : sample;
                      })
                    }
                    className="text-[11.5px] font-semibold text-[#0F766E] hover:underline cursor-pointer"
                  >
                    + Chèn SHA-256 mẫu (test đổi tên notepad.exe → game.exe)
                  </button>
                </div>
                <textarea
                  rows={3}
                  value={sha256HashesInput}
                  onChange={(e) => setSha256HashesInput(e.target.value)}
                  placeholder="64 ký tự hex SHA-256..."
                  className="w-full rounded-xl border border-[#CBD5E1] px-3.5 py-2 text-[12.5px] font-mono-num text-[#102A43] focus:outline-none focus:border-[#0F766E]"
                />
              </div>

              {fingerprintError && (
                <div className="rounded-xl bg-[#FFF1F2] border border-[#FECDD3] px-3.5 py-2 text-[12.5px] font-medium text-[#BE123C]">
                  {fingerprintError}
                </div>
              )}

              <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-[#EEF3F6]">
                <button
                  type="button"
                  onClick={() => setAppFingerprintTarget(null)}
                  className="px-4 py-2 rounded-xl border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-[13.5px] font-semibold text-[#475569] cursor-pointer"
                >
                  Hủy
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[13.5px] font-semibold shadow-xs cursor-pointer"
                >
                  Lưu nhận diện SHA-256
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showPrivacyModal && (
        <PrivacyPolicyModal onClose={() => setShowPrivacyModal(false)} />
      )}
    </div>
  );
}
