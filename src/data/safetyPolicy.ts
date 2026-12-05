export interface SafetyExceptionItem {
  id: 'school_portal' | 'child_helpline_111' | 'emergency_services' | 'os_emergency_calls';
  title: string;
  scope: 'web' | 'app' | 'lock_bypass';
  examples: string[];
  description: string;
  alwaysAllowed: boolean;
}

export const SAFETY_EXCEPTIONS: SafetyExceptionItem[] = [
  {
    id: 'school_portal',
    title: 'Cổng thông tin trường học',
    scope: 'web',
    examples: ['*.edu.vn', 'moet.gov.vn', 'vnedu.vn', 'smas.edu.vn', 'lms.*'],
    description:
      'Cổng thông tin nhà trường, sổ liên lạc điện tử và hệ thống học tập chính thức luôn được giữ mở.',
    alwaysAllowed: true,
  },
  {
    id: 'child_helpline_111',
    title: 'Tổng đài quốc gia bảo vệ trẻ em 111',
    scope: 'web',
    examples: ['111', 'tongdai111.vn', 'treem.gov.vn'],
    description:
      'Đường dây nóng và cổng hỗ trợ bảo vệ trẻ em 111 không bao giờ bị lọc web hay chặn ứng dụng.',
    alwaysAllowed: true,
  },
  {
    id: 'emergency_services',
    title: 'Dịch vụ cứu hộ khẩn cấp',
    scope: 'web',
    examples: ['112 (Cứu nạn)', '113 (Công an)', '114 (PCCC)', '115 (Cấp cứu)', 'moh.gov.vn'],
    description:
      'Các dịch vụ cứu hộ, cấp cứu y tế và an ninh khẩn cấp luôn được phép truy cập ở mọi chế độ.',
    alwaysAllowed: true,
  },
  {
    id: 'os_emergency_calls',
    title: 'Cuộc gọi khẩn cấp của hệ điều hành',
    scope: 'lock_bypass',
    examples: ['OS Emergency Call', '111', '112', '113', '114', '115'],
    description:
      'Việc khóa máy hoặc kiểm soát chương trình chạy không bao giờ chặn cuộc gọi khẩn cấp của hệ điều hành.',
    alwaysAllowed: true,
  },
];

export const LOCK_EMERGENCY_NOTICE =
  'Việc khóa máy không bao giờ chặn cuộc gọi khẩn cấp của hệ điều hành (111, 112, 113, 114, 115).';

export const PROTECTED_WEB_EXCEPTIONS = SAFETY_EXCEPTIONS.filter(
  (item) => item.scope === 'web'
);

export function isProtectedWebCategoryName(name: string): boolean {
  const lower = name.trim().toLowerCase();
  return (
    lower.includes('trường học') ||
    lower.includes('111') ||
    lower.includes('cứu hộ') ||
    lower.includes('khẩn cấp')
  );
}

export function isProtectedAppName(name: string): boolean {
  const lower = name.trim().toLowerCase();
  return (
    lower.includes('trường học') ||
    lower.includes('111') ||
    lower.includes('cứu hộ') ||
    lower.includes('khẩn cấp') ||
    lower.includes('emergency')
  );
}

const PROTECTED_SCHOOL_SUFFIXES = ['.edu.vn', '.edu', '.ac.vn'];
const PROTECTED_WEB_HOSTS = new Set([
  'moet.gov.vn',
  'vnedu.vn',
  'smas.edu.vn',
  'olm.vn',
  'vio.edu.vn',
  'vioedu.vn',
  'khanacademy.org',
  'tongdai111.vn',
  'treem.gov.vn',
  'molisa.gov.vn',
  'moh.gov.vn',
  'bocongan.gov.vn',
  'chinhphu.vn',
  'cuuhokhancap.vn',
  '111',
  '112',
  '113',
  '114',
  '115',
]);

export function isProtectedWebDomain(domain: string): boolean {
  const norm = domain
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split('?')[0]
    .split(':')[0]
    .replace(/\.+$/, '');
  if (!norm) return false;
  if (PROTECTED_WEB_HOSTS.has(norm)) return true;
  if (PROTECTED_SCHOOL_SUFFIXES.some((s) => norm.endsWith(s))) return true;
  if (norm.startsWith('lms.')) return true;
  for (const h of PROTECTED_WEB_HOSTS) {
    if (h.includes('.') && norm.endsWith(`.${h}`)) return true;
  }
  return false;
}
