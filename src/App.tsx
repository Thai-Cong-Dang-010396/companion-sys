/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AuditLogEntry,
  BenchmarkDatasetConfig,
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
  OgkHttpError,
  OgkServerEvent,
  OgkStateSnapshot,
  ParentAuthProfile,
  ParentDeviceSummary,
  ParentReportSummary,
  UpdateAgeProfilePayload,
  UpdateBenchmarkDatasetPayload,
  UpdateDeviceProfilePayload,
  UpsertDomainCatalogEntryPayload,
  useOgkClient,
} from './client';
import { ChildAgent } from './components/ChildAgent';
import { ParentApp } from './components/ParentApp';
import { ParentConfigModal } from './components/ParentConfigModal';
import { ParentLoginGate } from './components/ParentLoginGate';
import { ParentPairingModal } from './components/ParentPairingModal';
import { ParentSecurityModal } from './components/ParentSecurityModal';
import { TopShell } from './components/TopShell';
import { DEFAULT_BENCHMARK_DATASET_CONFIG } from './data/domainCatalog';
import { AGE_PROFILES } from './data/initialData';
import {
  AgeProfileOption,
  AgeTierId,
  AppCategory,
  AppMode,
  AppRule,
  CategoryBudgetRule,
  ChildRequest,
  createDefaultScheduleMatrix,
  isScheduleSlotAllowed,
  ParentTab,
  RemoteCommandNotice,
  TaskRewardItem,
  WarningLevel,
  WebCategoryRule,
  WebPolicy,
  WeeklyUsageDay,
} from './types';

const EMPTY_DEVICE_INFO: DeviceSummaryInfo = {
  childName: '',
  childAge: 0,
  deviceName: '',
  online: false,
  paired: false,
  lastSyncedText: 'Chưa ghép đôi',
  consentDate: '',
};

const EMPTY_REPORTS: ParentReportSummary = {
  weeklyTotalDuration: '0p',
  topWeeklyApps: [],
  categoryDistribution: [],
};

function formatParentApiError(err: unknown, fallback: string): string {
  if (err instanceof OgkHttpError) {
    if (err.status === 401 || err.status === 403) {
      return `OGK-Server từ chối phiên đăng nhập (HTTP ${err.status}). Vui lòng đăng nhập lại.`;
    }
    return err.message;
  }
  return err instanceof Error ? err.message : fallback;
}

function resolveInitialAppMode(): AppMode {
  if (typeof window !== 'undefined') {
    const queryMode = new URLSearchParams(window.location.search)
      .get('mode')
      ?.trim()
      .toLowerCase();
    if (queryMode === 'child' || queryMode === 'agent') return 'child';
    if (queryMode === 'parent') return 'parent';

    const runtimeMode = window.__OGK_CONFIG__?.defaultMode
      ?.trim()
      .toLowerCase();
    if (runtimeMode === 'child' || runtimeMode === 'agent') return 'child';
    if (runtimeMode === 'parent') return 'parent';
  }
  const env = (import.meta.env ?? {}) as Record<string, string | undefined>;
  const envMode = env.VITE_OGK_DEFAULT_MODE?.trim().toLowerCase();
  if (envMode === 'child' || envMode === 'agent') return 'child';
  return 'parent';
}

export default function App() {
  const [mode, setMode] = useState<AppMode>(resolveInitialAppMode);
  const [activeTab, setActiveTab] = useState<ParentTab>('overview');
  const [isConfigModalOpen, setIsConfigModalOpen] = useState<boolean>(false);
  const [isPairingModalOpen, setIsPairingModalOpen] = useState<boolean>(false);
  const [isSecurityModalOpen, setIsSecurityModalOpen] = useState<boolean>(false);
  const [parentDevices, setParentDevices] = useState<ParentDeviceSummary[]>([]);
  const [childrenList, setChildrenList] = useState<ChildProfileItem[]>([]);
  const [selectedChildId, setSelectedChildId] = useState<string>('');
  const selectedChildIdRef = useRef<string>('');
  selectedChildIdRef.current = selectedChildId;
  const [parentProfile, setParentProfile] = useState<ParentAuthProfile | null>(null);
  const [policyVersion, setPolicyVersion] = useState<number>(1);
  const [policySignature, setPolicySignature] = useState<string | null>(null);

  const [apps, setApps] = useState<AppRule[]>([]);
  const [webCategories, setWebCategories] = useState<WebCategoryRule[]>([]);
  const [safeSearchEnabled, setSafeSearchEnabled] = useState<boolean>(true);
  const [requests, setRequests] = useState<ChildRequest[]>([]);
  const [selectedAgeTier, setSelectedAgeTier] = useState<AgeTierId>('9-11');

  const [usedMinutesToday, setUsedMinutesToday] = useState<number>(0);
  const [bonusMinutes, setBonusMinutes] = useState<number>(0);
  const [entertainmentRemaining, setEntertainmentRemaining] =
    useState<number>(0);
  const [limitPausedToday, setLimitPausedToday] = useState<boolean>(false);
  const [lockedByParent, setLockedByParent] = useState<boolean>(false);
  const [quotaLocked, setQuotaLocked] = useState<boolean>(false);
  const [weekdayLimitMinutes, setWeekdayLimitMinutes] = useState<number>(120);
  const [weekendLimitMinutes, setWeekendLimitMinutes] = useState<number>(120);
  const [remoteNotice, setRemoteNotice] = useState<RemoteCommandNotice | null>(
    null
  );

  const [deviceInfo, setDeviceInfo] =
    useState<DeviceSummaryInfo>(EMPTY_DEVICE_INFO);
  const [weeklyUsage, setWeeklyUsage] = useState<WeeklyUsageDay[]>([]);
  const [reports, setReports] = useState<ParentReportSummary>(EMPTY_REPORTS);
  const [ageProfiles, setAgeProfiles] =
    useState<AgeProfileOption[]>(AGE_PROFILES);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);

  const [scheduleMatrix, setScheduleMatrix] = useState<boolean[][]>(() =>
    createDefaultScheduleMatrix(true)
  );
  const [scheduleLocked, setScheduleLocked] = useState<boolean>(false);
  const [graceRemainingSeconds, setGraceRemainingSeconds] =
    useState<number>(0);
  const [activeWarningLevel, setActiveWarningLevel] =
    useState<WarningLevel | null>(null);
  const [isIdlePaused, setIsIdlePaused] = useState<boolean>(false);
  const [clockTamperCount, setClockTamperCount] = useState<number>(0);
  const [lastClockTamperMessage, setLastClockTamperMessage] = useState<
    string | null
  >(null);
  const [categoryBudgets, setCategoryBudgets] = useState<CategoryBudgetRule[]>(
    []
  );
  const [activeCategory, setActiveCategory] = useState<AppCategory | null>(
    null
  );
  const [tasks, setTasks] = useState<TaskRewardItem[]>([]);
  const [dnsStats, setDnsStats] = useState<DnsProxyStats | null>(null);
  const [domainCatalogOverrides, setDomainCatalogOverrides] = useState<
    DomainCatalogRuleOverride[]
  >([]);
  const [benchmarkDataset, setBenchmarkDataset] =
    useState<BenchmarkDatasetConfig>(DEFAULT_BENCHMARK_DATASET_CONFIG);

  const [parentSyncState, setParentSyncState] = useState<
    'loading' | 'ready' | 'error'
  >('ready');
  const [parentSyncError, setParentSyncError] = useState<string | null>(null);
  const [pendingActionKey, setPendingActionKey] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [authErrorMessage, setAuthErrorMessage] = useState<string | null>(null);

  const clearParentData = useCallback(() => {
    setApps([]);
    setWebCategories([]);
    setSafeSearchEnabled(true);
    setRequests([]);
    setSelectedAgeTier('9-11');
    setUsedMinutesToday(0);
    setBonusMinutes(0);
    setEntertainmentRemaining(0);
    setLimitPausedToday(false);
    setLockedByParent(false);
    setQuotaLocked(false);
    setWeekdayLimitMinutes(120);
    setWeekendLimitMinutes(120);
    setRemoteNotice(null);
    setDeviceInfo(EMPTY_DEVICE_INFO);
    setWeeklyUsage([]);
    setReports(EMPTY_REPORTS);
    setAgeProfiles(AGE_PROFILES);
    setAuditLogs([]);
    setScheduleMatrix(createDefaultScheduleMatrix(true));
    setScheduleLocked(false);
    setGraceRemainingSeconds(0);
    setActiveWarningLevel(null);
    setIsIdlePaused(false);
    setClockTamperCount(0);
    setLastClockTamperMessage(null);
    setCategoryBudgets([]);
    setActiveCategory(null);
    setTasks([]);
    setDnsStats(null);
    setDomainCatalogOverrides([]);
    setBenchmarkDataset(DEFAULT_BENCHMARK_DATASET_CONFIG);
    setPolicyVersion(1);
    setPolicySignature(null);
  }, []);

  const showActionSuccess = useCallback((msg: string) => {
    setActionError(null);
    setActionSuccess(msg);
    window.setTimeout(() => {
      setActionSuccess((curr) => (curr === msg ? null : curr));
    }, 4000);
  }, []);

  const showActionError = useCallback((msg: string) => {
    setActionSuccess(null);
    setActionError(msg);
  }, []);

  const applySnapshot = useCallback((snapshot: OgkStateSnapshot) => {
    setApps(snapshot.apps);
    setWebCategories(snapshot.webCategories);
    setSafeSearchEnabled(snapshot.safeSearchEnabled);
    setRequests(snapshot.requests);
    setSelectedAgeTier(snapshot.selectedAgeTier);
    setUsedMinutesToday(snapshot.usedMinutesToday);
    setBonusMinutes(snapshot.bonusMinutes);
    setEntertainmentRemaining(snapshot.entertainmentRemaining);
    setLimitPausedToday(snapshot.limitPausedToday);
    setLockedByParent(Boolean(snapshot.lockedByParent));
    setQuotaLocked(Boolean(snapshot.quotaLocked));
    if (snapshot.weekdayLimitMinutes !== undefined) {
      setWeekdayLimitMinutes(snapshot.weekdayLimitMinutes);
    }
    if (snapshot.weekendLimitMinutes !== undefined) {
      setWeekendLimitMinutes(snapshot.weekendLimitMinutes);
    }
    setRemoteNotice(snapshot.remoteNotice);
    if (snapshot.deviceInfo) {
      setDeviceInfo({
        ...snapshot.deviceInfo,
        paired: snapshot.deviceInfo.paired ?? snapshot.agentPaired,
      });
    } else {
      setDeviceInfo((prev) => ({
        ...prev,
        online: snapshot.agentOnline,
        paired: snapshot.agentPaired ?? prev.paired,
      }));
    }
    if (snapshot.weeklyUsage) setWeeklyUsage(snapshot.weeklyUsage);
    if (snapshot.reports) setReports(snapshot.reports);
    if (snapshot.ageProfiles) setAgeProfiles(snapshot.ageProfiles);
    if (snapshot.auditLogs) setAuditLogs(snapshot.auditLogs);
    if (snapshot.scheduleMatrix) setScheduleMatrix(snapshot.scheduleMatrix);
    setScheduleLocked(Boolean(snapshot.scheduleLocked));
    setGraceRemainingSeconds(snapshot.graceRemainingSeconds ?? 0);
    setActiveWarningLevel(snapshot.activeWarningLevel ?? null);
    setIsIdlePaused(Boolean(snapshot.isIdlePaused));
    setClockTamperCount(snapshot.clockTamperCount ?? 0);
    setLastClockTamperMessage(snapshot.lastClockTamperMessage ?? null);
    if (snapshot.categoryBudgets) setCategoryBudgets(snapshot.categoryBudgets);
    setActiveCategory(snapshot.activeCategory ?? null);
    if (snapshot.tasks) setTasks(snapshot.tasks);
    if (snapshot.dnsStats !== undefined) setDnsStats(snapshot.dnsStats);
    if (snapshot.domainCatalogOverrides !== undefined) {
      setDomainCatalogOverrides(snapshot.domainCatalogOverrides ?? []);
    }
    if (snapshot.benchmarkDataset) {
      setBenchmarkDataset(snapshot.benchmarkDataset);
    }
    if (snapshot.policyVersion !== undefined) setPolicyVersion(snapshot.policyVersion);
    if (snapshot.policySignature !== undefined) {
      setPolicySignature(snapshot.policySignature ?? null);
    }
    if (snapshot.childId) {
      setSelectedChildId((prev) => prev || snapshot.childId || '');
    }
  }, []);

  const handleServerEvent = useCallback(
    (event: OgkServerEvent) => {
      switch (event.type) {
        case 'agent:status':
          setDeviceInfo((prev) => ({
            ...prev,
            online: event.payload.online,
            paired: event.payload.paired ?? prev.paired,
            lastSyncedText: event.payload.lastSeenAt || prev.lastSyncedText,
          }));
          break;
        case 'usage:updated':
          setUsedMinutesToday(event.payload.usedMinutesToday);
          setEntertainmentRemaining(event.payload.entertainmentRemaining);
          if (event.payload.weeklyUsage) {
            setWeeklyUsage(event.payload.weeklyUsage);
          }
          break;
        case 'request:created':
          setRequests((prev) =>
            prev.some((r) => r.id === event.payload.id)
              ? prev
              : [event.payload, ...prev]
          );
          break;
        case 'request:resolved':
          setRequests((prev) =>
            prev.map((r) =>
              r.id === event.payload.id
                ? { ...r, status: event.payload.status }
                : r
            )
          );
          break;
        case 'remote:command':
          setRemoteNotice(event.payload);
          if (event.payload.type === 'pause_today') {
            setLimitPausedToday(true);
            setQuotaLocked(false);
          } else if (event.payload.type === 'resume_today') {
            setLimitPausedToday(false);
          } else if (event.payload.type === 'lock_now') {
            setLockedByParent(true);
          } else if (event.payload.type === 'unlock') {
            setLockedByParent(false);
            setQuotaLocked(false);
          } else if (event.payload.type === 'add_minutes_15') {
            setQuotaLocked(false);
            setGraceRemainingSeconds(0);
          }
          break;
        case 'rule:updated':
          if (event.payload.apps) setApps(event.payload.apps);
          if (event.payload.webCategories)
            setWebCategories(event.payload.webCategories);
          if (event.payload.safeSearchEnabled !== undefined)
            setSafeSearchEnabled(event.payload.safeSearchEnabled);
          if (event.payload.ageTier) setSelectedAgeTier(event.payload.ageTier);
          if (event.payload.ageProfiles)
            setAgeProfiles(event.payload.ageProfiles);
          if (event.payload.limitPausedToday !== undefined)
            setLimitPausedToday(event.payload.limitPausedToday);
          break;
        case 'report:updated':
          setReports(event.payload);
          break;
        case 'device:snapshot':
          applySnapshot(event.payload);
          break;
      }
    },
    [applySnapshot]
  );

  // Only require Parent login for OGK-Server; Agent connects directly via 127.0.0.1 + X-OGK-Local-Token
  const [shouldConnectParentWs, setShouldConnectParentWs] = useState<boolean>(
    false
  );

  const {
    client,
    config,
    isMockMode,
    wsStatus,
    wsAttempt,
    wsError,
    updateConfig,
    reconnectWs,
  } = useOgkClient({
    mode: mode === 'child' ? 'agent' : 'parent',
    autoConnectWs: shouldConnectParentWs,
    onServerEvent: handleServerEvent,
  });

  const isParentAuthenticated =
    isMockMode || Boolean(config.parentToken && config.serverUrl);

  useEffect(() => {
    if (!isParentAuthenticated) {
      setParentDevices([]);
      setChildrenList([]);
      setSelectedChildId('');
      setParentProfile(null);
      clearParentData();
    }
  }, [isParentAuthenticated, clearParentData]);

  useEffect(() => {
    setShouldConnectParentWs(
      mode === 'parent' &&
        isParentAuthenticated &&
        (isMockMode || Boolean(config.deviceId))
    );
  }, [mode, isParentAuthenticated, isMockMode, config.deviceId]);

  const handleParentUnauthorized = useCallback(
    (err: unknown): boolean => {
      if (
        !isMockMode &&
        err instanceof OgkHttpError &&
        (err.status === 401 || err.status === 403)
      ) {
        setAuthErrorMessage(
          `Phiên đăng nhập OGK-Server đã hết hạn hoặc không hợp lệ (HTTP ${err.status}). Vui lòng đăng nhập lại.`
        );
        updateConfig({ parentToken: '', deviceId: '' });
        setParentDevices([]);
        setChildrenList([]);
        setSelectedChildId('');
        setParentProfile(null);
        clearParentData();
        return true;
      }
      return false;
    },
    [isMockMode, updateConfig, clearParentData]
  );

  const syncParentState = useCallback(
    async (signal?: AbortSignal, options?: { silent?: boolean }) => {
      const silent = Boolean(options?.silent);
      if (!isParentAuthenticated) {
        setParentSyncState('ready');
        setParentSyncError(null);
        return;
      }

      if (!silent) {
        setParentSyncState('loading');
        setParentSyncError(null);
      }

      try {
        if (isMockMode) {
          const [snapshot, devList, childRows, profile] = await Promise.all([
            client.parent.getState(signal),
            client.parent.listDevices(signal).catch(() => []),
            client.parent.listChildren(signal).catch(() => []),
            client.parent.getProfile(signal).catch(() => null),
          ]);
          if (signal?.aborted) return;
          applySnapshot(snapshot);
          setParentDevices(devList);
          setChildrenList(childRows);
          if (
            childRows.length > 0 &&
            (!selectedChildIdRef.current ||
              !childRows.some((c) => c.id === selectedChildIdRef.current))
          ) {
            selectedChildIdRef.current = childRows[0].id;
            setSelectedChildId(childRows[0].id);
          }
          if (profile) setParentProfile(profile);
          setParentSyncState('ready');
          return;
        }

        const [devList, childRows, profile] = await Promise.all([
          client.parent.listDevices(signal),
          client.parent.listChildren(signal).catch(() => []),
          client.parent.getProfile(signal).catch(() => null),
        ]);
        if (signal?.aborted) return;
        setParentDevices(devList);
        setChildrenList(childRows);
        if (
          childRows.length > 0 &&
          (!selectedChildIdRef.current ||
            !childRows.some((c) => c.id === selectedChildIdRef.current))
        ) {
          selectedChildIdRef.current = childRows[0].id;
          setSelectedChildId(childRows[0].id);
        }
        if (profile) setParentProfile(profile);

        if (devList.length === 0) {
          if (client.getConfig().deviceId !== '') {
            updateConfig({ deviceId: '' });
          }
          clearParentData();
          setParentSyncState('ready');
          return;
        }

        const currentId = client.getConfig().deviceId;
        const targetId =
          currentId && devList.some((d) => d.deviceId === currentId)
            ? currentId
            : devList[0].deviceId;

        if (targetId !== currentId) {
          updateConfig({ deviceId: targetId });
          return;
        }

        const snapshot = await client.parent.getState(signal);
        if (signal?.aborted) return;
        applySnapshot(snapshot);
        setParentSyncState('ready');
        setParentSyncError(null);
      } catch (err) {
        if (signal?.aborted) return;
        if (handleParentUnauthorized(err)) {
          setParentSyncState('ready');
          return;
        }
        if (!silent) {
          setParentSyncState('error');
          setParentSyncError(
            formatParentApiError(
              err,
              'Không thể tải dữ liệu từ OGK-Server.'
            )
          );
        }
      }
    },
    [
      client,
      isMockMode,
      isParentAuthenticated,
      applySnapshot,
      clearParentData,
      updateConfig,
      handleParentUnauthorized,
    ]
  );

  const handleSelectDevice = useCallback(
    (nextDeviceId: string) => {
      const matched = parentDevices.find((d) => d.deviceId === nextDeviceId);
      if (matched?.childId) {
        selectedChildIdRef.current = matched.childId;
        setSelectedChildId(matched.childId);
      }
      updateConfig({ deviceId: nextDeviceId });
    },
    [parentDevices, updateConfig]
  );

  const handleSelectChild = useCallback(
    (nextChildId: string) => {
      selectedChildIdRef.current = nextChildId;
      setSelectedChildId(nextChildId);
      const devForChild = parentDevices.find((d) => d.childId === nextChildId);
      if (devForChild && devForChild.deviceId !== config.deviceId) {
        updateConfig({ deviceId: devForChild.deviceId });
      }
    },
    [parentDevices, config.deviceId, updateConfig]
  );

  // Initial REST load in Parent mode (re-runs when deviceId changes too)
  useEffect(() => {
    if (mode !== 'parent' || !isParentAuthenticated) return;
    const controller = new AbortController();
    syncParentState(controller.signal);
    return () => controller.abort();
  }, [mode, isParentAuthenticated, config.deviceId, syncParentState]);

  // Re-sync REST state when WebSocket recovers from a reconnect
  const prevWsStatusRef = useRef(wsStatus);
  useEffect(() => {
    const prev = prevWsStatusRef.current;
    prevWsStatusRef.current = wsStatus;
    if (
      mode === 'parent' &&
      isParentAuthenticated &&
      !isMockMode &&
      config.serverUrl &&
      wsStatus === 'connected' &&
      (prev === 'reconnecting' || prev === 'connecting')
    ) {
      const controller = new AbortController();
      syncParentState(controller.signal);
      return () => controller.abort();
    }
  }, [
    mode,
    isParentAuthenticated,
    isMockMode,
    config.serverUrl,
    wsStatus,
    syncParentState,
  ]);

  // Keep mock mode parent view synced with real-time quota countdown ticks
  useEffect(() => {
    if (mode !== 'parent' || !isParentAuthenticated || !isMockMode) return;
    const timer = window.setInterval(() => {
      client.parent
        .getState()
        .then(applySnapshot)
        .catch(() => {});
    }, 2000);
    return () => window.clearInterval(timer);
  }, [mode, isParentAuthenticated, isMockMode, client, applySnapshot]);

  // While viewing an online real device that still has seed placeholders, poll lightly
  // so newly discovered OS apps from the child's machine appear automatically.
  const hasSeedApps = apps.some((a) => a.source === 'seed');
  useEffect(() => {
    if (
      mode !== 'parent' ||
      !isParentAuthenticated ||
      isMockMode ||
      !config.deviceId ||
      !deviceInfo.online ||
      !hasSeedApps
    ) {
      return;
    }
    const timer = window.setInterval(() => {
      void syncParentState(undefined, { silent: true });
    }, 5000);
    return () => window.clearInterval(timer);
  }, [
    mode,
    isParentAuthenticated,
    isMockMode,
    config.deviceId,
    deviceInfo.online,
    hasSeedApps,
    syncParentState,
  ]);

  // Periodically refresh real device Online/Offline presence & on window focus
  useEffect(() => {
    if (mode !== 'parent' || !isParentAuthenticated || isMockMode) {
      return;
    }
    const timer = window.setInterval(() => {
      void syncParentState(undefined, { silent: true });
    }, 20000);
    const onFocus = () => {
      void syncParentState(undefined, { silent: true });
    };
    window.addEventListener('focus', onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener('focus', onFocus);
    };
  }, [mode, isParentAuthenticated, isMockMode, syncParentState]);

  const activeAgeProfile =
    ageProfiles.find((p) => p.id === selectedAgeTier) ??
    ageProfiles[1] ??
    AGE_PROFILES[1];
  const dayOfWeek = new Date().getDay();
  const isWeekendToday = dayOfWeek === 0 || dayOfWeek === 6;
  const todayBaseLimit = isWeekendToday
    ? activeAgeProfile.weekendLimitMinutes ??
      weekendLimitMinutes ??
      activeAgeProfile.dailyLimitMinutes
    : activeAgeProfile.weekdayLimitMinutes ??
      weekdayLimitMinutes ??
      activeAgeProfile.dailyLimitMinutes;
  const dailyLimitMinutes = todayBaseLimit + bonusMinutes;

  const handleJumpToFeature = (tab: ParentTab) => {
    setMode('parent');
    setActiveTab(tab);
  };

  const handleToggleApp = async (
    id: string,
    options?: {
      enabled?: boolean;
      category?: AppCategory;
      reason?: string;
      durationLabel?: string;
      durationMinutes?: number;
      executableNames?: string[];
      sha256Hashes?: string[];
    }
  ) => {
    const prevApps = apps;
    const target = apps.find((a) => a.id === id);
    const nextEnabled =
      options?.enabled !== undefined
        ? options.enabled
        : target
        ? !target.enabled
        : true;
    const categoryIconMap: Record<AppCategory, AppRule['iconType']> = {
      'Học tập': 'math',
      'Trình duyệt': 'browser',
      'Giải trí': 'video',
      Game: 'game',
      Khác: 'other',
    };
    const isCategoryChange = Boolean(
      options?.category && target && options.category !== target.category
    );

    setApps((prev) =>
      prev.map((app) => {
        if (app.id !== id) return app;
        const nextCategory = options?.category ?? app.category;
        const catChanged =
          options?.category !== undefined && options.category !== app.category;
        const nextIcon = catChanged ? categoryIconMap[nextCategory] : app.iconType;
        const nextSource = catChanged
          ? ('parent_custom' as const)
          : app.source === 'seed'
          ? ('parent_custom' as const)
          : app.source;
        const nextExe = options?.executableNames ?? app.executableNames;
        const nextHashes = options?.sha256Hashes ?? app.sha256Hashes;
        const categoryOnlyEdit =
          options?.category !== undefined &&
          nextEnabled === app.enabled &&
          options.reason === undefined &&
          options.durationLabel === undefined &&
          options.durationMinutes === undefined &&
          options.executableNames === undefined &&
          options.sha256Hashes === undefined;
        if (nextEnabled) {
          return {
            ...app,
            enabled: true,
            category: nextCategory,
            iconType: nextIcon,
            source: nextSource,
            executableNames: nextExe,
            sha256Hashes: nextHashes,
            blockReason: null,
            blockDurationLabel: null,
            blockUntil: null,
          };
        }
        if (categoryOnlyEdit) {
          return {
            ...app,
            category: nextCategory,
            iconType: nextIcon,
            source: nextSource,
          };
        }
        return {
          ...app,
          enabled: false,
          category: nextCategory,
          iconType: nextIcon,
          source: nextSource,
          executableNames: nextExe,
          sha256Hashes: nextHashes,
          blockReason:
            options?.reason?.trim() ||
            'Tạm khóa để con tập trung học tập, xong bài có thể gửi lời xin mở lại.',
          blockDurationLabel:
            options?.durationLabel?.trim() ||
            (options?.durationMinutes
              ? `Trong ${options.durationMinutes} phút`
              : 'Cho đến khi phụ huynh mở lại'),
        };
      })
    );
    setPendingActionKey(`app-${id}`);

    try {
      const updated = await client.parent.toggleApp(id, nextEnabled, options);
      setApps(updated);
      client.parent.getAuditLogs().then(setAuditLogs).catch(() => {});
      showActionSuccess(
        isCategoryChange
          ? `Đã chuyển nhóm “${target?.name ?? 'ứng dụng'}” sang ${options?.category}.`
          : `Đã ${nextEnabled ? 'cho phép' : 'chặn'} “${target?.name ?? 'ứng dụng'}”.`
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setApps(prevApps);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(
              err,
              'Không thể lưu cấu hình ứng dụng lên OGK-Server.'
            )
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleRescanApps = async () => {
    setPendingActionKey('rescan-apps');
    try {
      const updated = await client.parent.rescanApps();
      setApps(updated);
      showActionSuccess(
        'Đã gửi lệnh quét lại ứng dụng thực tế trên máy trẻ. Danh sách sẽ tự động cập nhật sau vài giây.'
      );
      if (!isMockMode && config.serverUrl) {
        window.setTimeout(() => {
          void syncParentState();
        }, 2500);
        window.setTimeout(() => {
          void syncParentState();
        }, 5500);
      }
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể gửi lệnh quét lại ứng dụng.')
        );
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleChangeWebPolicy = async (
    id: string,
    policy: WebPolicy,
    reason?: string
  ) => {
    const prevCategories = webCategories;
    setWebCategories((prev) =>
      prev.map((cat) =>
        cat.id === id
          ? {
              ...cat,
              policy,
              reason:
                policy === 'allow'
                  ? null
                  : reason !== undefined
                  ? reason.trim() || null
                  : cat.reason ?? null,
            }
          : cat
      )
    );
    setPendingActionKey(`web-${id}`);

    try {
      const updated = await client.parent.updateWebPolicy(id, policy, reason);
      setWebCategories(updated);
      client.parent.getAuditLogs().then(setAuditLogs).catch(() => {});
      showActionSuccess('Đã cập nhật chính sách lọc web và lý do lên OGK-Server.');
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setWebCategories(prevCategories);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể cập nhật chính sách lọc web.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleToggleSafeSearch = async () => {
    const prevValue = safeSearchEnabled;
    const next = !safeSearchEnabled;
    setSafeSearchEnabled(next);
    setPendingActionKey('safesearch');

    try {
      const confirmed = await client.parent.toggleSafeSearch(next);
      setSafeSearchEnabled(confirmed);
      client.parent.getAuditLogs().then(setAuditLogs).catch(() => {});
      showActionSuccess(
        `Đã ${confirmed ? 'bật' : 'tắt'} SafeSearch & YouTube Hạn chế.`
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setSafeSearchEnabled(prevValue);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể cập nhật SafeSearch.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleApplyWebPreset = async (ageTier: AgeTierId) => {
    setPendingActionKey(`web-preset-${ageTier}`);
    try {
      const updated = await client.parent.applyWebCategoryPreset(ageTier);
      setWebCategories(updated);
      client.parent.getAuditLogs().then(setAuditLogs).catch(() => {});
      showActionSuccess(
        `Đã áp dụng chính sách lọc web 6 nhóm mặc định cho lứa tuổi ${ageTier}.`
      );
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể áp dụng bộ lọc web mặc định.')
        );
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleTestDns = async (
    domain: string,
    qtype: 'A' | 'AAAA' | 'CNAME' = 'A'
  ): Promise<DnsTestResult> => {
    const res = await client.parent.testDnsQuery(domain, qtype);
    if (res.dnsStats) {
      setDnsStats(res.dnsStats);
    }
    return res;
  };

  const handleRunDnsBenchmark = async (): Promise<DnsBenchmarkResult> => {
    return client.parent.runDnsBenchmark();
  };

  const handleGetDomainCatalog = async (): Promise<DomainCatalogResponse> => {
    return client.parent.getDomainCatalog();
  };

  const handleAddDomainCatalogEntry = async (
    payload: UpsertDomainCatalogEntryPayload
  ): Promise<boolean> => {
    setPendingActionKey('catalog-add');
    try {
      const snapshot = await client.parent.addDomainCatalogEntry(payload);
      applySnapshot(snapshot);
      showActionSuccess(
        `Đã thêm tên miền ${payload.domain} vào bảng phân loại và đồng bộ luật lọc.`
      );
      return true;
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể thêm tên miền vào bảng phân loại.')
        );
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleUpdateDomainCatalogEntry = async (
    payload: UpsertDomainCatalogEntryPayload
  ): Promise<boolean> => {
    setPendingActionKey(`catalog-edit-${payload.originalDomain ?? payload.domain}`);
    try {
      const snapshot = await client.parent.updateDomainCatalogEntry(payload);
      applySnapshot(snapshot);
      showActionSuccess(
        `Đã cập nhật phân loại cho tên miền ${payload.domain} và đồng bộ xuống máy trẻ.`
      );
      return true;
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể cập nhật tên miền trong bảng phân loại.')
        );
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleDeleteDomainCatalogEntry = async (
    domain: string
  ): Promise<boolean> => {
    setPendingActionKey(`catalog-del-${domain}`);
    try {
      const snapshot = await client.parent.deleteDomainCatalogEntry(domain);
      applySnapshot(snapshot);
      showActionSuccess(`Đã xóa tên miền ${domain} khỏi bảng phân loại.`);
      return true;
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể xóa tên miền khỏi bảng phân loại.')
        );
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleResetDomainCatalog = async (): Promise<boolean> => {
    setPendingActionKey('catalog-reset');
    try {
      const snapshot = await client.parent.resetDomainCatalog();
      applySnapshot(snapshot);
      showActionSuccess('Đã khôi phục bảng phân loại tên miền 6 nhóm về mặc định.');
      return true;
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể khôi phục bảng phân loại tên miền.')
        );
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleUpdateBenchmarkDataset = async (
    payload: UpdateBenchmarkDatasetPayload
  ): Promise<boolean> => {
    setPendingActionKey('benchmark-dataset');
    try {
      const snapshot = await client.parent.updateBenchmarkDataset(payload);
      applySnapshot(snapshot);
      showActionSuccess(
        payload.resetToDefault
          ? 'Đã khôi phục bộ dữ liệu kiểm thử 6 nhóm & 50/20 về mặc định.'
          : 'Đã lưu bộ dữ liệu kiểm thử lọc web tùy chỉnh.'
      );
      return true;
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể cập nhật bộ dữ liệu kiểm thử.')
        );
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleResolveRequest = async (
    id: string,
    decision: 'approved' | 'rejected'
  ) => {
    const prevRequests = requests;
    const prevBonus = bonusMinutes;
    const prevEntertainment = entertainmentRemaining;
    const prevApps = apps;
    const prevLocked = lockedByParent;
    const prevQuotaLocked = quotaLocked;
    const prevScheduleLocked = scheduleLocked;
    const prevPaused = limitPausedToday;
    const prevGrace = graceRemainingSeconds;
    const prevWarn = activeWarningLevel;

    const target = requests.find((r) => r.id === id);
    setRequests((prev) =>
      prev.map((r) => (r.id === id ? { ...r, status: decision } : r))
    );

    if (decision === 'approved' && target) {
      if (target.type === 'extra_time' && target.minutesDelta) {
        setBonusMinutes((prev) => prev + target.minutesDelta!);
        setEntertainmentRemaining((prev) => prev + target.minutesDelta!);
      } else if (target.type === 'open_app') {
        const titleLower = (target.title ?? '').toLowerCase();
        const isDeviceUnlock =
          titleLower.includes('mở khóa thiết bị') ||
          titleLower.includes('mo khoa thiet bi') ||
          titleLower.includes('mở khóa máy') ||
          titleLower.includes('mo khoa may') ||
          titleLower.includes('unlock device');
        const matchesAppOrWeb =
          apps.some((app) => titleLower.includes(app.name.toLowerCase())) ||
          webCategories.some((cat) =>
            titleLower.includes(cat.name.toLowerCase())
          );
        if (
          isDeviceUnlock ||
          (!matchesAppOrWeb &&
            (titleLower.includes('mở khóa') ||
              titleLower.includes('mo khoa') ||
              titleLower.includes('unlock')))
        ) {
          setLockedByParent(false);
          if (
            usedMinutesToday < dailyLimitMinutes &&
            isScheduleSlotAllowed(scheduleMatrix)
          ) {
            setQuotaLocked(false);
            setScheduleLocked(false);
            setGraceRemainingSeconds(0);
            setActiveWarningLevel(null);
            setLimitPausedToday(false);
          } else if (
            quotaLocked ||
            graceRemainingSeconds > 0 ||
            scheduleLocked
          ) {
            setQuotaLocked(false);
            setScheduleLocked(false);
            setGraceRemainingSeconds(0);
            setActiveWarningLevel(null);
            setLimitPausedToday(true);
          }
        } else if (!matchesAppOrWeb) {
          setApps((prev) =>
            prev.map((app) =>
              app.id === 'app-puzzle' ? { ...app, enabled: true } : app
            )
          );
        }
      }
    }

    setPendingActionKey(id);

    try {
      const snapshot = await client.parent.resolveRequest(id, decision);
      applySnapshot(snapshot);
      showActionSuccess(
        decision === 'approved'
          ? `Đã duyệt yêu cầu “${target?.title ?? ''}” và đồng bộ xuống máy con.`
          : `Đã từ chối yêu cầu “${target?.title ?? ''}”.`
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setRequests(prevRequests);
        setBonusMinutes(prevBonus);
        setEntertainmentRemaining(prevEntertainment);
        setApps(prevApps);
        setLockedByParent(prevLocked);
        setQuotaLocked(prevQuotaLocked);
        setScheduleLocked(prevScheduleLocked);
        setLimitPausedToday(prevPaused);
        setGraceRemainingSeconds(prevGrace);
        setActiveWarningLevel(prevWarn);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể gửi quyết định duyệt/từ chối.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleSendRemoteCommand = async (
    type: RemoteCommandNotice['type'],
    options?: {
      reason?: string;
      durationLabel?: string;
      durationMinutes?: number;
    }
  ): Promise<boolean> => {
    const prevNotice = remoteNotice;
    const prevPaused = limitPausedToday;
    const prevLocked = lockedByParent;
    const prevQuotaLocked = quotaLocked;
    const prevBonus = bonusMinutes;
    const prevEntertainment = entertainmentRemaining;

    const labelMap: Record<RemoteCommandNotice['type'], string> = {
      add_minutes_15: 'Cộng thêm 15 phút',
      break_15: 'Cho nghỉ 15 phút',
      pause_today: 'Tạm dừng giới hạn hôm nay',
      resume_today: 'Bật giới hạn hôm nay',
      lock_now: 'Khóa máy ngay',
      unlock: 'Mở khóa máy',
    };

    const now = new Date();
    const timeLabel = now.toLocaleTimeString('vi-VN', {
      hour: '2-digit',
      minute: '2-digit',
    });

    const hasRemainingTimeToday = usedMinutesToday < dailyLimitMinutes;
    const scheduleAllowedNow = isScheduleSlotAllowed(scheduleMatrix, now);

    if (type === 'add_minutes_15') {
      const nextLimit = dailyLimitMinutes + 15;
      const neededDelta =
        usedMinutesToday > dailyLimitMinutes
          ? usedMinutesToday - dailyLimitMinutes + 15
          : 15;
      setLimitPausedToday(false);
      setBonusMinutes((prev) => prev + neededDelta);
      setEntertainmentRemaining((prev) => prev + 15);
      setQuotaLocked(false);
      setGraceRemainingSeconds(0);
      setActiveWarningLevel(null);
      if (usedMinutesToday < nextLimit + (neededDelta - 15)) {
        setQuotaLocked(false);
      }
    } else if (type === 'pause_today') {
      setLimitPausedToday(true);
      setQuotaLocked(false);
      setScheduleLocked(false);
      setGraceRemainingSeconds(0);
      setActiveWarningLevel(null);
    } else if (type === 'resume_today') {
      setLimitPausedToday(false);
      setGraceRemainingSeconds(0);
      setActiveWarningLevel(null);
      setScheduleLocked(!scheduleAllowedNow);
      setQuotaLocked(!hasRemainingTimeToday);
    } else if (type === 'lock_now') {
      setLockedByParent(true);
    } else if (type === 'unlock') {
      setLockedByParent(false);
      if (hasRemainingTimeToday && scheduleAllowedNow) {
        setQuotaLocked(false);
        setScheduleLocked(false);
        setGraceRemainingSeconds(0);
        setActiveWarningLevel(null);
        setLimitPausedToday(false);
      } else {
        setQuotaLocked(false);
        setScheduleLocked(false);
        setGraceRemainingSeconds(0);
        setActiveWarningLevel(null);
        setLimitPausedToday(true);
      }
    }
    const lockDurationText =
      options?.durationLabel?.trim() ||
      (options?.durationMinutes ? `Trong ${options.durationMinutes} phút` : '');
    const lockReasonText = options?.reason?.trim();
    const lockMessage =
      lockDurationText || lockReasonText
        ? `Phụ huynh tạm khóa máy${lockDurationText ? ` (${lockDurationText})` : ''}.${lockReasonText ? ` Lý do: ${lockReasonText}.` : ''} Con hãy lưu bài đang làm nhé. Cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115) không bao giờ bị chặn.`
        : 'Phụ huynh yêu cầu khóa máy sau 60 giây — con hãy lưu bài đang làm nhé. Cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115) không bao giờ bị chặn.';

    setRemoteNotice({
      id: `cmd-${Date.now()}`,
      type,
      title: labelMap[type],
      message:
        type === 'add_minutes_15'
          ? 'Phụ huynh vừa cộng thêm 15 phút sử dụng máy hôm nay.'
          : type === 'break_15'
          ? 'Phụ huynh tạm dừng đồng hồ giới hạn 15 phút để con nghỉ ngơi mắt.'
          : type === 'pause_today'
          ? 'Phụ huynh đã bỏ giới hạn thời gian cho riêng hôm nay.'
          : type === 'resume_today'
          ? 'Phụ huynh đã bật lại giới hạn thời gian cho hôm nay.'
          : type === 'unlock'
          ? prevPaused && hasRemainingTimeToday && scheduleAllowedNow
            ? 'Phụ huynh đã mở khóa máy từ xa. Hôm nay vẫn còn thời gian nên giới hạn hôm nay đã tự động bật lại.'
            : 'Phụ huynh đã mở khóa máy từ xa để con tiếp tục học tập.'
          : lockMessage,
      sentAt: timeLabel,
    });

    setPendingActionKey(`remote-${type}`);

    try {
      const notice = await client.parent.sendRemoteCommand(type, options);
      setRemoteNotice(notice);
      client.parent.getState().then(applySnapshot).catch(() => {});
      showActionSuccess(
        `Đã gửi lệnh “${labelMap[type]}” — hiển thị công khai trên máy Bé ${deviceInfo.childName}.`
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setRemoteNotice(prevNotice);
        setLimitPausedToday(prevPaused);
        setLockedByParent(prevLocked);
        setQuotaLocked(prevQuotaLocked);
        setBonusMinutes(prevBonus);
        setEntertainmentRemaining(prevEntertainment);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể gửi lệnh điều khiển từ xa.')
          );
        }
        return false;
      }
      showActionSuccess(
        `Đã gửi lệnh “${labelMap[type]}” — hiển thị công khai trên máy Bé ${deviceInfo.childName}.`
      );
      return true;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleSelectAgeTier = async (
    tierOrPayload: AgeTierId | UpdateAgeProfilePayload,
    note?: string
  ) => {
    const payload: UpdateAgeProfilePayload =
      typeof tierOrPayload === 'string'
        ? { ageTier: tierOrPayload, ...(note ? { note } : {}) }
        : tierOrPayload;
    const tier = payload.ageTier;
    const prevTier = selectedAgeTier;
    const prevBonus = bonusMinutes;
    const prevPaused = limitPausedToday;

    setSelectedAgeTier(tier);
    if (tier !== prevTier) {
      setBonusMinutes(0);
      setLimitPausedToday(false);
    }
    setPendingActionKey(`tier-${tier}`);

    try {
      const snapshot = await client.parent.selectAgeTier(payload, note);
      applySnapshot(snapshot);
      showActionSuccess(
        payload.resetToDefault
          ? 'Đã khôi phục mặc định chính sách & hạn mức độ tuổi, đồng thời ghi nhật ký cho con.'
          : 'Đã cập nhật chính sách, hạn mức theo ngày & ghi nhật ký để con xem và đồng thuận.'
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setSelectedAgeTier(prevTier);
        setBonusMinutes(prevBonus);
        setLimitPausedToday(prevPaused);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể cập nhật hồ sơ độ tuổi.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleUpdateDeviceProfile = async (
    payload: UpdateDeviceProfilePayload
  ): Promise<boolean> => {
    setPendingActionKey('device-profile');
    try {
      const snapshot = await client.parent.updateDeviceProfile(payload);
      applySnapshot(snapshot);
      if (snapshot.deviceInfo) {
        setParentDevices((prev) =>
          prev.map((d) =>
            d.deviceId === config.deviceId
              ? {
                  ...d,
                  childName: snapshot.deviceInfo!.childName,
                  childAge: snapshot.deviceInfo!.childAge,
                  deviceName: snapshot.deviceInfo!.deviceName,
                }
              : d
          )
        );
      }
      showActionSuccess(
        'Đã cập nhật thông tin hồ sơ & ghi nhật ký thay đổi để con xem và đồng thuận.'
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể cập nhật hồ sơ trẻ.')
          );
        }
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleRefreshAuditLogs = useCallback(async () => {
    if (!isParentAuthenticated) return;
    try {
      const logs = await client.parent.getAuditLogs();
      setAuditLogs(logs);
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể tải nhật ký thay đổi.')
        );
      }
    }
  }, [client, isParentAuthenticated, handleParentUnauthorized, showActionError]);

  const handleUpdateScheduleMatrix = async (
    nextMatrix: boolean[][],
    note?: string
  ): Promise<boolean> => {
    const prevMatrix = scheduleMatrix;
    const prevScheduleLocked = scheduleLocked;
    const prevPaused = limitPausedToday;
    const prevAllowed = isScheduleSlotAllowed(prevMatrix);
    const nextAllowed = isScheduleSlotAllowed(nextMatrix);
    const noteLower = (note ?? '').toLowerCase();

    setScheduleMatrix(nextMatrix);
    if (!nextAllowed && (prevAllowed || noteLower.includes('khóa khung'))) {
      setLimitPausedToday(false);
      setScheduleLocked(true);
    } else if (nextAllowed) {
      setScheduleLocked(false);
    }
    setPendingActionKey('schedule-matrix');
    try {
      const snapshot = await client.parent.updateScheduleMatrix(
        nextMatrix,
        note
      );
      applySnapshot(snapshot);
      showActionSuccess(
        !nextAllowed
          ? 'Đã khóa khung giờ hiện tại và đồng bộ lệnh khóa xuống máy con.'
          : 'Đã lưu ma trận lịch tuần 7×48 (bước 30 phút) và đồng bộ xuống máy con.'
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        setScheduleMatrix(prevMatrix);
        setScheduleLocked(prevScheduleLocked);
        setLimitPausedToday(prevPaused);
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể lưu lịch tuần 7×48.')
          );
        }
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleUpdateCategoryBudgets = async (
    budgets: CategoryBudgetInput[],
    note?: string
  ): Promise<boolean> => {
    setPendingActionKey('category-budgets');
    try {
      const snapshot = await client.parent.updateCategoryBudgets(budgets, note);
      applySnapshot(snapshot);
      showActionSuccess(
        'Đã lưu ngân sách độc lập theo nhóm ứng dụng xuống OGK-Agent.'
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(
              err,
              'Không thể lưu ngân sách theo nhóm ứng dụng.'
            )
          );
        }
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleCreateTask = async (
    payload: CreateTaskRewardPayload
  ): Promise<boolean> => {
    setPendingActionKey('create-task');
    try {
      const snapshot = await client.parent.createTask(payload);
      applySnapshot(snapshot);
      showActionSuccess(
        `Đã giao nhiệm vụ “${payload.title}” (+${payload.rewardMinutes} phút thưởng) cho con.`
      );
      return true;
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể tạo nhiệm vụ thưởng giờ.')
          );
        }
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleReviewTask = async (
    taskId: string,
    decision: 'approved' | 'rejected'
  ): Promise<void> => {
    setPendingActionKey(`task-${taskId}`);
    try {
      const snapshot = await client.parent.reviewTask(taskId, decision);
      applySnapshot(snapshot);
      showActionSuccess(
        decision === 'approved'
          ? 'Đã duyệt hoàn thành nhiệm vụ và cộng thưởng phút dùng máy cho con.'
          : 'Đã nhắc con hoàn thành thêm nhiệm vụ.'
      );
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể duyệt nhiệm vụ.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleCreateChild = async (
    payload: CreateChildProfilePayload
  ): Promise<boolean> => {
    setPendingActionKey('create-child');
    try {
      const created = await client.parent.createChild(payload);
      setChildrenList((prev) => [...prev, created]);
      selectedChildIdRef.current = created.id;
      setSelectedChildId(created.id);
      showActionSuccess(
        `Đã thêm hồ sơ Bé ${created.name} (${created.age} tuổi). Hãy bấm “Ghép đôi máy trẻ (Mã 8 ký tự)” để kết nối máy của bé.`
      );
      return true;
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể tạo hồ sơ trẻ mới.')
        );
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleDeleteChild = async (childId: string): Promise<boolean> => {
    const targetChild = childrenList.find((c) => c.id === childId);
    setPendingActionKey(`delete-child-${childId}`);
    try {
      const res = await client.parent.deleteChild(childId);
      const revokedSet = new Set(res.revokedDeviceIds ?? []);
      const nextChildren = childrenList.filter((c) => c.id !== childId);
      const nextDevices = parentDevices.filter(
        (d) => d.childId !== childId && !revokedSet.has(d.deviceId)
      );
      setChildrenList(nextChildren);
      setParentDevices(nextDevices);

      let nextChildId = selectedChildIdRef.current;
      if (!nextChildren.some((c) => c.id === nextChildId)) {
        nextChildId = nextChildren[0]?.id ?? '';
        selectedChildIdRef.current = nextChildId;
        setSelectedChildId(nextChildId);
      }

      if (
        !nextDevices.some((d) => d.deviceId === config.deviceId)
      ) {
        const nextDeviceForChild =
          nextDevices.find((d) => d.childId === nextChildId) ?? nextDevices[0];
        const nextDevId = nextDeviceForChild?.deviceId ?? '';
        updateConfig({ deviceId: nextDevId });
        if (!nextDevId) {
          clearParentData();
        }
      }

      showActionSuccess(
        `Đã xóa hồ sơ Bé ${res.childName || targetChild?.name || ''}${
          revokedSet.size > 0
            ? ` và gỡ ${revokedSet.size} thiết bị đi kèm`
            : ''
        }.`
      );
      return true;
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể xóa hồ sơ trẻ.')
        );
      }
      return false;
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleRevokeDevice = async (deviceId: string): Promise<void> => {
    setPendingActionKey(`revoke-${deviceId}`);
    try {
      await client.parent.revokeDevice(deviceId);
      const nextDevices = parentDevices.filter((d) => d.deviceId !== deviceId);
      setParentDevices(nextDevices);
      client.parent.listChildren().then(setChildrenList).catch(() => {});
      if (config.deviceId === deviceId) {
        const nextId = nextDevices[0]?.deviceId ?? '';
        updateConfig({ deviceId: nextId });
        if (!nextId) clearParentData();
      }
      showActionSuccess(
        `Đã gỡ thiết bị ${deviceId} và thu hồi toàn bộ chứng chỉ truy cập của thiết bị này.`
      );
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể gỡ thiết bị.')
        );
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleWipeChildData = async (childId?: string): Promise<void> => {
    const targetId =
      childId ||
      selectedChildId ||
      parentDevices.find((d) => d.deviceId === config.deviceId)?.childId ||
      childrenList[0]?.id ||
      '';
    if (!targetId) {
      showActionError('Chưa xác định được hồ sơ trẻ để xóa dữ liệu.');
      return;
    }
    setPendingActionKey(`wipe-${targetId}`);
    try {
      const res = await client.parent.wipeChildData(targetId);
      if (config.deviceId || isMockMode) {
        const snap = await client.parent.getState().catch(() => null);
        if (snap) applySnapshot(snap);
      }
      showActionSuccess(
        `${res.message} (Đã xóa ${res.deletedServerRecords} bản ghi server và gửi lệnh xóa cache tới ${res.dispatchedAgentDevices.length} thiết bị).`
      );
    } catch (err) {
      if (!handleParentUnauthorized(err)) {
        showActionError(
          formatParentApiError(err, 'Không thể xóa dữ liệu của trẻ.')
        );
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  const handleDeleteTask = async (taskId: string): Promise<void> => {
    setPendingActionKey(`task-del-${taskId}`);
    try {
      const snapshot = await client.parent.deleteTask(taskId);
      applySnapshot(snapshot);
      showActionSuccess('Đã xóa nhiệm vụ.');
    } catch (err) {
      if (!isMockMode && config.serverUrl) {
        if (!handleParentUnauthorized(err)) {
          showActionError(
            formatParentApiError(err, 'Không thể xóa nhiệm vụ.')
          );
        }
      }
    } finally {
      setPendingActionKey(null);
    }
  };

  return (
    <div className="min-h-screen bg-[#F2F6F9] py-5 px-4 sm:px-6 lg:px-8">
      <div className="max-w-[1240px] mx-auto space-y-5">
        <TopShell
          mode={mode}
          onModeChange={setMode}
          activeTab={activeTab}
          onJumpToFeature={handleJumpToFeature}
          showFeatureMap={mode === 'parent' && isParentAuthenticated}
        />

        {mode === 'parent' ? (
          isParentAuthenticated ? (
            <ParentApp
              activeTab={activeTab}
              onSelectTab={setActiveTab}
              apps={apps}
              onToggleApp={handleToggleApp}
              onRescanApps={handleRescanApps}
              webCategories={webCategories}
              onChangeWebPolicy={handleChangeWebPolicy}
              safeSearchEnabled={safeSearchEnabled}
              onToggleSafeSearch={handleToggleSafeSearch}
              requests={requests}
              onResolveRequest={handleResolveRequest}
              onSendRemoteCommand={handleSendRemoteCommand}
              lastRemoteCommand={remoteNotice}
              lockedByParent={lockedByParent}
              quotaLocked={quotaLocked}
              weekdayLimitMinutes={weekdayLimitMinutes}
              weekendLimitMinutes={weekendLimitMinutes}
              selectedAgeTier={selectedAgeTier}
              onSelectAgeTier={handleSelectAgeTier}
              usedMinutesToday={usedMinutesToday}
              dailyLimitMinutes={dailyLimitMinutes}
              entertainmentRemaining={entertainmentRemaining}
              limitPausedToday={limitPausedToday}
              deviceInfo={deviceInfo}
              weeklyUsage={weeklyUsage}
              reports={reports}
              ageProfiles={ageProfiles}
              auditLogs={auditLogs}
              onUpdateDeviceProfile={handleUpdateDeviceProfile}
              onRefreshAuditLogs={handleRefreshAuditLogs}
              scheduleMatrix={scheduleMatrix}
              scheduleLocked={scheduleLocked}
              graceRemainingSeconds={graceRemainingSeconds}
              activeWarningLevel={activeWarningLevel}
              isIdlePaused={isIdlePaused}
              clockTamperCount={clockTamperCount}
              lastClockTamperMessage={lastClockTamperMessage}
              categoryBudgets={categoryBudgets}
              activeCategory={activeCategory}
              tasks={tasks}
              onUpdateScheduleMatrix={handleUpdateScheduleMatrix}
              onUpdateCategoryBudgets={handleUpdateCategoryBudgets}
              onCreateTask={handleCreateTask}
              onReviewTask={handleReviewTask}
              onDeleteTask={handleDeleteTask}
              dnsStats={dnsStats}
              onApplyWebPreset={handleApplyWebPreset}
              onTestDns={handleTestDns}
              onRunDnsBenchmark={handleRunDnsBenchmark}
              onGetDomainCatalog={handleGetDomainCatalog}
              domainCatalogOverrides={domainCatalogOverrides}
              benchmarkDataset={benchmarkDataset}
              onAddDomainCatalogEntry={handleAddDomainCatalogEntry}
              onUpdateDomainCatalogEntry={handleUpdateDomainCatalogEntry}
              onDeleteDomainCatalogEntry={handleDeleteDomainCatalogEntry}
              onResetDomainCatalog={handleResetDomainCatalog}
              onUpdateBenchmarkDataset={handleUpdateBenchmarkDataset}
              parentSyncState={parentSyncState}
              parentSyncError={parentSyncError}
              onRetrySync={() => syncParentState()}
              pendingActionKey={pendingActionKey}
              actionError={actionError}
              actionSuccess={actionSuccess}
              isMockMode={isMockMode}
              wsStatus={wsStatus}
              serverUrl={config.serverUrl}
              activeDeviceId={config.deviceId}
              devices={parentDevices}
              childrenList={childrenList}
              selectedChildId={selectedChildId}
              policyVersion={policyVersion}
              policySignature={policySignature}
              onSelectDevice={handleSelectDevice}
              onSelectChild={handleSelectChild}
              onCreateChild={handleCreateChild}
              onDeleteChild={handleDeleteChild}
              onRevokeDevice={handleRevokeDevice}
              onWipeChildData={handleWipeChildData}
              onOpenPairingModal={() => setIsPairingModalOpen(true)}
              onOpenConnectionConfig={() => setIsConfigModalOpen(true)}
              onOpenSecurityModal={() => setIsSecurityModalOpen(true)}
              parentProfile={parentProfile}
              onLogout={async () => {
                await client.parent.logout().catch(() => {});
                if (isMockMode) {
                  client.mockAdapter.reset();
                }
                updateConfig({ parentToken: '', deviceId: '', useMock: false });
                setParentDevices([]);
                setChildrenList([]);
                setSelectedChildId('');
                setParentProfile(null);
                clearParentData();
                setAuthErrorMessage(null);
                setActionError(null);
                setActionSuccess(null);
                setParentSyncError(null);
              }}
            />
          ) : (
            <ParentLoginGate
              client={client}
              config={config}
              initialError={authErrorMessage}
              onApplyConfig={updateConfig}
              onAuthenticated={(snapshot, devices, profile) => {
                setAuthErrorMessage(null);
                setParentDevices(devices);
                setParentProfile(profile ?? null);
                if (snapshot) {
                  applySnapshot(snapshot);
                } else {
                  clearParentData();
                }
                setParentSyncState('ready');
                setParentSyncError(null);
              }}
              onEnterMockMode={() => {
                setAuthErrorMessage(null);
                updateConfig({ useMock: true });
              }}
            />
          )
        ) : (
          <ChildAgent
            client={client}
            config={config}
            onApplyConfig={updateConfig}
            onRequestSubmitted={(created) => {
              if (isMockMode) {
                setRequests((prev) =>
                  prev.some((r) => r.id === created.id)
                    ? prev
                    : [created, ...prev]
                );
              }
            }}
            onNoticeDismissed={() => setRemoteNotice(null)}
          />
        )}

        <ParentConfigModal
          isOpen={isConfigModalOpen}
          onClose={() => setIsConfigModalOpen(false)}
          client={client}
          config={config}
          wsStatus={wsStatus}
          wsAttempt={wsAttempt}
          wsError={wsError}
          onApplyConfig={updateConfig}
          onReconnectWs={reconnectWs}
          onStateSynced={(snapshot, devices, profile) => {
            setParentDevices(devices);
            if (profile !== undefined) {
              setParentProfile(profile);
            }
            if (snapshot) {
              applySnapshot(snapshot);
            } else {
              clearParentData();
            }
            setParentSyncState('ready');
            setParentSyncError(null);
          }}
        />

        <ParentPairingModal
          isOpen={isPairingModalOpen}
          onClose={() => setIsPairingModalOpen(false)}
          client={client}
          childrenList={childrenList}
          selectedChildId={selectedChildId}
          selectedChild={
            childrenList.find((c) => c.id === selectedChildId) ?? null
          }
          onChildrenUpdated={(nextChildren) => {
            setChildrenList(nextChildren);
          }}
          onDevicesUpdated={(nextDevices) => {
            setParentDevices(nextDevices);
            client.parent.listChildren().then(setChildrenList).catch(() => {});
          }}
          onDevicePaired={(newDeviceId, targetChildId) => {
            if (targetChildId) {
              selectedChildIdRef.current = targetChildId;
              setSelectedChildId(targetChildId);
            }
            updateConfig({ deviceId: newDeviceId });
            showActionSuccess(
              `Đã ghép đôi thành công và chuyển sang thiết bị ${newDeviceId}.`
            );
          }}
        />

        <ParentSecurityModal
          isOpen={isSecurityModalOpen}
          onClose={() => setIsSecurityModalOpen(false)}
          client={client}
          profile={parentProfile}
          isMockMode={isMockMode}
          onProfileUpdated={(updated) => {
            setParentProfile(updated);
          }}
        />
      </div>
    </div>
  );
}
