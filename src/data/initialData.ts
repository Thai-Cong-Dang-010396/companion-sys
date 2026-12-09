import {
  AgeProfileOption,
  AppRule,
  ChildRequest,
  WebCategoryRule,
  WeeklyUsageDay,
} from '../types';

export const INITIAL_APPS: AppRule[] = [
  {
    id: 'app-math',
    name: 'Phần mềm học Toán',
    verification: 'SHA-256 ✓ · chữ ký hợp lệ',
    category: 'Học tập',
    scheduleText: 'Cả ngày · 06:00–21:00',
    enabled: true,
    iconType: 'math',
    executableNames: ['geogebra.exe', 'mathapp.exe'],
    sha256Hashes: [
      '2f6f0c1d88a22f3491b4c0dc3e4c518e42d810c19d74f63e85a14c6b9d3b1011',
    ],
  },
  {
    id: 'app-browser',
    name: 'Trình duyệt (đã lọc web)',
    verification: 'SHA-256 ✓ · DNS 127.0.0.1:53',
    category: 'Trình duyệt',
    scheduleText: 'Cả ngày, SafeSearch bật',
    enabled: true,
    iconType: 'browser',
    executableNames: ['chrome.exe', 'msedge.exe', 'firefox.exe'],
    sha256Hashes: [],
  },
  {
    id: 'app-video',
    name: 'Trình xem video',
    verification: 'SHA-256 ✓ · chữ ký hợp lệ',
    category: 'Giải trí',
    scheduleText: 'Tối đa 60 phút/ngày',
    enabled: true,
    iconType: 'video',
    executableNames: ['vlc.exe', 'videoplayer.exe'],
    sha256Hashes: [],
  },
  {
    id: 'app-puzzle',
    name: 'Game xếp hình',
    verification: 'SHA-256 ✓ · chống đổi tên .exe',
    category: 'Game',
    scheduleText: 'Chỉ T7–CN · 19:00–20:00',
    enabled: true,
    iconType: 'game',
    executableNames: ['game.exe', 'robloxplayerbeta.exe', 'puzzle-game.exe'],
    sha256Hashes: [
      'a8b9c0d1e2f30415263748596a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7',
    ],
  },
  {
    id: 'app-chat',
    name: 'App nhắn tin lạ',
    verification: 'SHA-256 ✓ · chặn theo hash',
    category: 'Giải trí',
    scheduleText: 'Bị chặn (không rõ nguồn)',
    enabled: false,
    iconType: 'chat',
    executableNames: ['unknownchat.exe', 'strangerchat.exe'],
    sha256Hashes: [
      '9c4d1f2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d',
    ],
  },
  {
    id: 'app-notepad',
    name: 'Notepad / Ghi chú',
    verification: 'C:\\Windows\\System32\\notepad.exe · SHA-256 tự động',
    category: 'Học tập',
    scheduleText: 'Mở · Test chặn & chống đổi tên .exe',
    enabled: true,
    iconType: 'math',
    executableNames: ['notepad.exe'],
    sha256Hashes: [],
  },
];

export const INITIAL_WEB_CATEGORIES: WebCategoryRule[] = [
  {
    id: 'education',
    name: 'Giáo dục',
    policy: 'allow',
  },
  {
    id: 'entertainment',
    name: 'Giải trí',
    policy: 'limit',
    reason: 'Nhóm giải trí chỉ mở trong khung giờ thư giãn theo thỏa thuận.',
  },
  {
    id: 'social',
    name: 'Mạng xã hội',
    policy: 'block',
    reason:
      'Mạng xã hội tạm chặn với lứa tuổi 6–11 để bảo vệ sự tập trung và an toàn trực tuyến.',
  },
  {
    id: 'games',
    name: 'Trò chơi',
    policy: 'block',
    reason:
      'Các trang trò chơi tạm chặn để con dành thời gian cho bài học và vận động.',
  },
  {
    id: 'inappropriate',
    name: 'Không phù hợp lứa tuổi',
    policy: 'block',
    reason:
      'Trang web thuộc nhóm không phù hợp lứa tuổi / tiềm ẩn rủi ro an toàn cho trẻ.',
  },
  {
    id: 'uncategorized',
    name: 'Chưa phân loại',
    policy: 'block',
    reason:
      'Trang web chưa được phân loại an toàn — mặc định chặn ở chế độ 6–11 tuổi.',
  },
];

export const INITIAL_REQUESTS: ChildRequest[] = [
  {
    id: 'req-1',
    type: 'extra_time',
    title: 'Xin thêm 20 phút',
    reason: 'Con cần hoàn thành bài thuyết trình nhóm môn Khoa học.',
    sender: 'Bé An',
    timestamp: '10 phút trước',
    status: 'pending',
    minutesDelta: 20,
    iconType: 'stopwatch',
  },
  {
    id: 'req-2',
    type: 'open_app',
    title: 'Xin mở “Game xếp hình”',
    reason: 'Con đã làm xong bài tập rồi ạ.',
    sender: 'Bé An',
    timestamp: 'Hôm qua',
    status: 'approved',
    iconType: 'puzzle',
  },
];

export const WEEKLY_USAGE: WeeklyUsageDay[] = [
  { day: 'T2', minutes: 95 },
  { day: 'T3', minutes: 80 },
  { day: 'T4', minutes: 110 },
  { day: 'T5', minutes: 70 },
  { day: 'T6', minutes: 105 },
  { day: 'T7', minutes: 150, overLimit: true },
  { day: 'CN', minutes: 120, overLimit: true },
];

export const TOP_WEEKLY_APPS = [
  {
    id: 'top-1',
    name: 'Phần mềm Toán',
    category: 'Học tập',
    duration: '4g 20p',
    iconType: 'math' as const,
  },
  {
    id: 'top-2',
    name: 'Trình duyệt (học)',
    category: 'Trình duyệt',
    duration: '3g 05p',
    iconType: 'browser' as const,
  },
  {
    id: 'top-3',
    name: 'Trình xem video',
    category: 'Giải trí',
    duration: '2g 40p',
    iconType: 'video' as const,
  },
  {
    id: 'top-4',
    name: 'Game xếp hình',
    category: 'Game',
    duration: '1g 10p',
    iconType: 'game' as const,
  },
];

export const CATEGORY_DISTRIBUTION = [
  { name: 'Học tập', percent: 58, color: '#0D8A72' },
  { name: 'Trình duyệt', percent: 22, color: '#2B6E9B' },
  { name: 'Giải trí', percent: 14, color: '#E07D19' },
  { name: 'Game', percent: 6, color: '#7858A6' },
];

export const AGE_PROFILES: AgeProfileOption[] = [
  {
    id: '6-8',
    ageRange: '6–8 tuổi',
    title: 'Chặt chẽ',
    dailyLimitMinutes: 90,
    weekdayLimitMinutes: 90,
    weekendLimitMinutes: 90,
    bullets: [
      'Chỉ app học tập',
      'Không game',
      'Web allowlist',
      '60–90 phút/ngày',
    ],
  },
  {
    id: '9-11',
    ageRange: '9–11 tuổi',
    title: 'Cân bằng',
    dailyLimitMinutes: 120,
    weekdayLimitMinutes: 120,
    weekendLimitMinutes: 120,
    bullets: [
      'Học tập + giải trí có hạn',
      'Game cuối tuần',
      'Lọc web theo danh mục',
      '2 giờ/ngày',
    ],
  },
  {
    id: '12-14',
    ageRange: '12–14 tuổi',
    title: 'Nới dần',
    dailyLimitMinutes: 180,
    weekdayLimitMinutes: 180,
    weekendLimitMinutes: 180,
    bullets: [
      'Tự quản phần lớn',
      'Chỉ chặn nội dung độc hại',
      'Báo cáo cùng xem',
      'Thỏa thuận thời gian',
    ],
  },
];
