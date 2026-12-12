import React, { useEffect, useMemo, useState } from 'react';
import { FileText, Search, ShieldCheck, X } from 'lucide-react';
import privacyMarkdown from '../../PRIVACY.md?raw';

interface PrivacyPolicyModalProps {
  onClose: () => void;
}

interface MarkdownTableBlock {
  kind: 'table';
  headers: string[];
  rows: string[][];
}

interface SpecRowItem {
  indexLabel: string;
  topic: string;
  detail: string;
  subItems: string[];
}

interface SpecTableBlock {
  kind: 'spec-table';
  rows: SpecRowItem[];
}

interface PrivacySection {
  id: string;
  tabLabel: string;
  title: string;
  description?: string;
  blocks: Array<MarkdownTableBlock | SpecTableBlock>;
}

interface ParsedPrivacyDoc {
  docTitle: string;
  docIntro: string;
  sections: PrivacySection[];
}

const TAB_LABELS_BY_PREFIX: Array<{ match: RegExp; id: string; tabLabel: string }> = [
  { match: /^1A\b/i, id: 'sec-1a', tabLabel: '1A. Sự kiện (7 trường)' },
  { match: /^1B\b/i, id: 'sec-1b', tabLabel: '1B. Hồ sơ & Bảo mật' },
  { match: /^2\b/i, id: 'sec-2', tabLabel: '2. Trường loại bỏ' },
  { match: /^3\b/i, id: 'sec-3', tabLabel: '3. Lưu trữ 90 ngày' },
  { match: /^4\b/i, id: 'sec-4', tabLabel: '4. Bảo mật & RBAC' },
  { match: /^5\b/i, id: 'sec-5', tabLabel: '5. Phạm vi hợp pháp' },
];

function stripMarkdownTokens(text: string): string {
  return text.replace(/`([^`]+)`/g, '$1').replace(/\*\*([^*]+)\*\*/g, '$1').replace(/\*([^*]+)\*/g, '$1');
}

function splitMarkdownTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  return trimmed.split('|').map((cell) => cell.trim());
}

function isSeparatorRow(line: string): boolean {
  const cells = splitMarkdownTableRow(line);
  return cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function splitTopicAndDetail(rawText: string): { topic: string; detail: string } {
  // Match **Topic**: Detail or **Topic** (note): Detail
  const boldColonMatch = rawText.match(/^\*\*([^*]+)\*\*\s*(?:\(([^)]+)\))?\s*[:：]\s*(.+)$/);
  if (boldColonMatch) {
    const baseTopic = boldColonMatch[1].trim();
    const paren = boldColonMatch[2]?.trim();
    const detail = boldColonMatch[3].trim();
    return {
      topic: paren ? `${baseTopic} (${paren})` : baseTopic,
      detail,
    };
  }
  const boldOnlyColon = rawText.match(/^\*\*([^*]+)\*\*\s*[:：]?\s*$/);
  if (boldOnlyColon) {
    return {
      topic: boldOnlyColon[1].trim(),
      detail: '',
    };
  }
  const colonIdx = rawText.indexOf(': ');
  if (colonIdx > 0 && colonIdx < 80) {
    return {
      topic: rawText.slice(0, colonIdx).trim(),
      detail: rawText.slice(colonIdx + 2).trim(),
    };
  }
  return {
    topic: rawText,
    detail: '',
  };
}

function parseSectionBlocks(lines: string[]): {
  description?: string;
  blocks: Array<MarkdownTableBlock | SpecTableBlock>;
} {
  const blocks: Array<MarkdownTableBlock | SpecTableBlock> = [];
  const introParts: string[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed || trimmed === '---') {
      i += 1;
      continue;
    }

    // Markdown table
    if (
      trimmed.startsWith('|') &&
      i + 1 < lines.length &&
      lines[i + 1].trim().startsWith('|') &&
      isSeparatorRow(lines[i + 1])
    ) {
      const headers = splitMarkdownTableRow(trimmed);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        const row = splitMarkdownTableRow(lines[i]);
        while (row.length < headers.length) row.push('');
        rows.push(row.slice(0, headers.length));
        i += 1;
      }
      blocks.push({ kind: 'table', headers, rows });
      continue;
    }

    // Numbered or bulleted list -> convert into structured SpecTableBlock
    if (/^(?:\d+\.|-)\s+/.test(trimmed)) {
      const specRows: SpecRowItem[] = [];
      let itemCounter = 0;

      while (i < lines.length) {
        const curRaw = lines[i];
        const curTrim = curRaw.trim();
        if (!curTrim) {
          i += 1;
          continue;
        }
        if (curTrim === '---' || curTrim.startsWith('|') || curTrim.startsWith('#')) {
          break;
        }

        const isIndentedSub = /^\s{2,}-\s+/.test(curRaw);
        const topMatch = !isIndentedSub ? curTrim.match(/^(?:(\d+)\.|-)\s+(.+)$/) : null;

        if (topMatch) {
          itemCounter += 1;
          const indexLabel = topMatch[1] ? `${topMatch[1]}` : `${itemCounter}`;
          const { topic, detail } = splitTopicAndDetail(topMatch[2]);
          specRows.push({
            indexLabel,
            topic,
            detail,
            subItems: [],
          });
          i += 1;
        } else if (isIndentedSub && specRows.length > 0) {
          const subText = curTrim.replace(/^-\s+/, '').trim();
          specRows[specRows.length - 1].subItems.push(subText);
          i += 1;
        } else {
          break;
        }
      }

      if (specRows.length > 0) {
        blocks.push({ kind: 'spec-table', rows: specRows });
      }
      continue;
    }

    // Regular prose line before any table/list
    introParts.push(trimmed);
    i += 1;
  }

  return {
    description: introParts.length > 0 ? introParts.join(' ') : undefined,
    blocks,
  };
}

function parsePrivacyMarkdown(markdown: string): ParsedPrivacyDoc {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  let docTitle = 'Chính sách Quyền riêng tư & Tối giản Dữ liệu';
  const docIntroLines: string[] = [];

  interface RawSection {
    heading: string;
    lines: string[];
  }
  const rawSections: RawSection[] = [];
  let current: RawSection | null = null;
  let seenFirstSection = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!seenFirstSection && trimmed.startsWith('# ')) {
      docTitle = trimmed.slice(2).trim();
      continue;
    }
    if (trimmed.startsWith('## ')) {
      seenFirstSection = true;
      const headingText = trimmed.slice(3).trim();
      // Skip wrapper heading ## 1. if ### 1A / ### 1B immediately follow
      if (/^1\.\s+Bảng ánh xạ/i.test(headingText)) {
        continue;
      }
      current = { heading: headingText, lines: [] };
      rawSections.push(current);
      continue;
    }
    if (trimmed.startsWith('### ')) {
      seenFirstSection = true;
      const subHeading = trimmed.slice(4).trim();
      current = { heading: subHeading, lines: [] };
      rawSections.push(current);
      continue;
    }

    if (!seenFirstSection) {
      if (trimmed && trimmed !== '---') {
        docIntroLines.push(trimmed);
      }
    } else if (current) {
      current.lines.push(line);
    }
  }

  const sections: PrivacySection[] = rawSections.map((sec, idx) => {
    const meta = TAB_LABELS_BY_PREFIX.find((item) => item.match.test(sec.heading));
    const parsed = parseSectionBlocks(sec.lines);
    return {
      id: meta?.id || `sec-${idx + 1}`,
      tabLabel: meta?.tabLabel || sec.heading,
      title: sec.heading,
      description: parsed.description,
      blocks: parsed.blocks,
    };
  });

  return {
    docTitle,
    docIntro: docIntroLines.join(' '),
    sections,
  };
}

function renderInlineMarkdown(text: string): React.ReactNode[] {
  const tokens: React.ReactNode[] = [];
  const regex = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let keyIdx = 0;

  while ((match = regex.exec(text)) !== null) {
    if (match.index > lastIndex) {
      tokens.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith('`') && token.endsWith('`')) {
      tokens.push(
        <code
          key={`code-${keyIdx++}`}
          className="px-1.5 py-0.5 rounded-md bg-[#F1F5F9] border border-[#E2E8F0] font-mono-num text-[11.5px] font-semibold text-[#0F172A] break-words"
        >
          {token.slice(1, -1)}
        </code>
      );
    } else if (token.startsWith('**') && token.endsWith('**')) {
      tokens.push(
        <strong key={`bold-${keyIdx++}`} className="font-semibold text-[#102A43]">
          {renderInlineMarkdown(token.slice(2, -2))}
        </strong>
      );
    } else if (token.startsWith('*') && token.endsWith('*')) {
      tokens.push(
        <em key={`em-${keyIdx++}`} className="italic text-[#334E68]">
          {renderInlineMarkdown(token.slice(1, -1))}
        </em>
      );
    }
    lastIndex = regex.lastIndex;
  }

  if (lastIndex < text.length) {
    tokens.push(text.slice(lastIndex));
  }

  return tokens;
}

export function PrivacyPolicyModal({ onClose }: PrivacyPolicyModalProps) {
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [activeSectionId, setActiveSectionId] = useState<string>('all');

  const parsedDoc = useMemo(() => parsePrivacyMarkdown(privacyMarkdown), []);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const filteredSections = useMemo(() => {
    return parsedDoc.sections
      .filter((sec) => activeSectionId === 'all' || sec.id === activeSectionId)
      .map((sec) => {
        if (!normalizedQuery) return sec;

        const headingMatches =
          stripMarkdownTokens(sec.title).toLowerCase().includes(normalizedQuery) ||
          (sec.description ? stripMarkdownTokens(sec.description).toLowerCase().includes(normalizedQuery) : false);

        if (headingMatches) return sec;

        const filteredBlocks = sec.blocks
          .map((block) => {
            if (block.kind === 'table') {
              const matchingRows = block.rows.filter((row) =>
                row.some((cell) => stripMarkdownTokens(cell).toLowerCase().includes(normalizedQuery))
              );
              return matchingRows.length > 0 ? { ...block, rows: matchingRows } : null;
            }
            const matchingSpecs = block.rows.filter((item) => {
              const haystack = [item.topic, item.detail, ...item.subItems]
                .map((s) => stripMarkdownTokens(s).toLowerCase())
                .join(' ');
              return haystack.includes(normalizedQuery);
            });
            return matchingSpecs.length > 0 ? { ...block, rows: matchingSpecs } : null;
          })
          .filter((b): b is MarkdownTableBlock | SpecTableBlock => b !== null);

        return {
          ...sec,
          blocks: filteredBlocks,
        };
      })
      .filter((sec) => sec.blocks.length > 0);
  }, [parsedDoc.sections, activeSectionId, normalizedQuery]);

  const totalVisibleRows = useMemo(() => {
    return filteredSections.reduce((acc, sec) => {
      return (
        acc +
        sec.blocks.reduce((bAcc, block) => bAcc + block.rows.length, 0)
      );
    }, 0);
  }, [filteredSections]);

  return (
    <div
      className="fixed inset-0 z-50 bg-[#102A43]/45 backdrop-blur-xs flex items-center justify-center p-3 sm:p-6"
      role="dialog"
      aria-modal="true"
      aria-labelledby="privacy-modal-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-6xl max-h-[90vh] rounded-2xl bg-white border border-[#DFEAEE] shadow-[0_24px_48px_rgba(16,42,67,0.18)] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-5 py-4 border-b border-[#E2E8F0] bg-[#F8FBFD] flex items-start justify-between gap-4">
          <div className="flex items-start gap-3 min-w-0">
            <div className="w-10 h-10 rounded-xl bg-[#0F766E] text-white flex items-center justify-center shrink-0">
              <FileText className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2
                  id="privacy-modal-title"
                  className="font-display text-[17px] sm:text-[18px] font-bold text-[#102A43] leading-snug"
                >
                  {renderInlineMarkdown(parsedDoc.docTitle)}
                </h2>
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-[#F0FDFA] border border-[#99F6E4] font-mono-num text-[11px] font-semibold text-[#0F766E] whitespace-nowrap">
                  <ShieldCheck className="w-3 h-3" />
                  PRIVACY.md
                </span>
              </div>
              {parsedDoc.docIntro && (
                <p className="mt-1 text-[12.5px] text-[#475569] leading-relaxed">
                  {renderInlineMarkdown(parsedDoc.docIntro)}
                </p>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Đóng bảng chính sách quyền riêng tư"
            className="w-8 h-8 rounded-xl border border-[#E2E8F0] bg-white hover:bg-[#F1F5F9] text-[#64748B] hover:text-[#102A43] flex items-center justify-center shrink-0 cursor-pointer transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Search & Section Filter Toolbar */}
        <div className="px-5 py-3 border-b border-[#E2E8F0] bg-white space-y-2.5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
            <div className="relative flex-1 max-w-md">
              <Search className="w-4 h-4 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Tìm trường dữ liệu, mục đích, thời hạn lưu, quyền xem..."
                className="w-full pl-9 pr-8 py-1.5 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] focus:bg-white focus:border-[#0F766E] focus:outline-hidden text-[13px] text-[#102A43] placeholder:text-[#94A3B8]"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Xóa từ khóa tìm kiếm"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#102A43] cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            <div className="text-[12px] font-medium text-[#64748B] font-mono-num whitespace-nowrap">
              Hiển thị <span className="font-bold text-[#102A43]">{totalVisibleRows}</span> mục trong{' '}
              <span className="font-bold text-[#102A43]">{filteredSections.length}</span> bảng
            </div>
          </div>

          <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
            <button
              type="button"
              onClick={() => setActiveSectionId('all')}
              className={`px-3 py-1.5 rounded-lg text-[12px] font-semibold whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                activeSectionId === 'all'
                  ? 'bg-[#102A43] text-white'
                  : 'bg-[#F1F5F9] text-[#475569] hover:bg-[#E2E8F0] hover:text-[#102A43]'
              }`}
            >
              Tất cả ({parsedDoc.sections.length})
            </button>
            {parsedDoc.sections.map((sec) => (
              <button
                key={sec.id}
                type="button"
                onClick={() => setActiveSectionId(sec.id)}
                className={`px-3 py-1.5 rounded-lg text-[12px] font-semibold whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                  activeSectionId === sec.id
                    ? 'bg-[#0F766E] text-white'
                    : 'bg-[#F1F5F9] text-[#475569] hover:bg-[#E2E8F0] hover:text-[#102A43]'
                }`}
              >
                {sec.tabLabel}
              </button>
            ))}
          </div>
        </div>

        {/* Body: Structured Tables */}
        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-6 bg-[#F8FAFC]">
          {filteredSections.length === 0 ? (
            <div className="rounded-2xl border border-[#E2E8F0] bg-white px-6 py-12 text-center space-y-2.5">
              <p className="text-[14px] font-semibold text-[#102A43]">
                Không tìm thấy mục nào khớp với từ khóa &ldquo;{searchQuery}&rdquo;
              </p>
              <p className="text-[12.5px] text-[#64748B]">
                Thử tìm theo tên trường (`subject`, `audit_logs`), thời hạn (`90 ngày`) hoặc vai trò (`child-view`).
              </p>
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setActiveSectionId('all');
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl bg-[#0F766E] hover:bg-[#0D9488] text-white text-[12.5px] font-semibold cursor-pointer"
              >
                Hiển thị toàn bộ tài liệu
              </button>
            </div>
          ) : (
            filteredSections.map((sec) => (
              <section
                key={sec.id}
                className="rounded-2xl border border-[#DFEAEE] bg-white overflow-hidden"
              >
                <div className="px-4 py-3 border-b border-[#E2E8F0] bg-[#F8FBFD]">
                  <h3 className="font-display text-[14.5px] font-bold text-[#102A43]">
                    {renderInlineMarkdown(sec.title)}
                  </h3>
                  {sec.description && (
                    <p className="mt-0.5 text-[12.5px] text-[#475569] leading-relaxed">
                      {renderInlineMarkdown(sec.description)}
                    </p>
                  )}
                </div>

                <div className="divide-y divide-[#E2E8F0]">
                  {sec.blocks.map((block, blockIdx) => {
                    if (block.kind === 'table') {
                      return (
                        <div key={`${sec.id}-tbl-${blockIdx}`} className="overflow-x-auto">
                          <table className="w-full min-w-[760px] border-collapse text-left">
                            <thead>
                              <tr className="bg-[#F1F5F9] border-b border-[#E2E8F0]">
                                {block.headers.map((header, hIdx) => (
                                  <th
                                    key={`${sec.id}-th-${hIdx}`}
                                    className={`px-3.5 py-2.5 text-[11.5px] font-bold uppercase tracking-wide text-[#475569] align-top ${
                                      hIdx === 0
                                        ? 'w-[18%]'
                                        : hIdx === 1
                                        ? 'w-[18%]'
                                        : hIdx === 2
                                        ? 'w-[28%]'
                                        : hIdx === 3
                                        ? 'w-[18%]'
                                        : 'w-[18%]'
                                    }`}
                                  >
                                    {renderInlineMarkdown(header)}
                                  </th>
                                ))}
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-[#EEF3F6]">
                              {block.rows.map((row, rIdx) => (
                                <tr
                                  key={`${sec.id}-row-${rIdx}`}
                                  className="hover:bg-[#F8FAFC] transition-colors"
                                >
                                  {row.map((cell, cIdx) => (
                                    <td
                                      key={`${sec.id}-cell-${rIdx}-${cIdx}`}
                                      className={`px-3.5 py-2.5 text-[12.5px] leading-relaxed align-top ${
                                        cIdx === 0
                                          ? 'font-medium text-[#102A43]'
                                          : 'text-[#334E68]'
                                      }`}
                                    >
                                      {renderInlineMarkdown(cell)}
                                    </td>
                                  ))}
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      );
                    }

                    return (
                      <div key={`${sec.id}-spec-${blockIdx}`} className="overflow-x-auto">
                        <table className="w-full min-w-[640px] border-collapse text-left">
                          <thead>
                            <tr className="bg-[#F1F5F9] border-b border-[#E2E8F0]">
                              <th className="w-12 px-3.5 py-2.5 text-[11.5px] font-bold uppercase tracking-wide text-[#475569] text-center">
                                #
                              </th>
                              <th className="w-[32%] px-3.5 py-2.5 text-[11.5px] font-bold uppercase tracking-wide text-[#475569]">
                                Hạng mục / Nguyên tắc
                              </th>
                              <th className="px-3.5 py-2.5 text-[11.5px] font-bold uppercase tracking-wide text-[#475569]">
                                Chi tiết thực thi &amp; Cam kết
                              </th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#EEF3F6]">
                            {block.rows.map((item, rIdx) => (
                              <tr
                                key={`${sec.id}-spec-row-${rIdx}`}
                                className="hover:bg-[#F8FAFC] transition-colors"
                              >
                                <td className="px-3.5 py-2.5 text-center font-mono-num text-[12px] font-semibold text-[#64748B] align-top">
                                  {item.indexLabel}
                                </td>
                                <td className="px-3.5 py-2.5 text-[12.5px] font-semibold text-[#102A43] leading-relaxed align-top">
                                  {renderInlineMarkdown(item.topic)}
                                </td>
                                <td className="px-3.5 py-2.5 text-[12.5px] text-[#334E68] leading-relaxed align-top space-y-1.5">
                                  {item.detail && <div>{renderInlineMarkdown(item.detail)}</div>}
                                  {item.subItems.length > 0 && (
                                    <ul className="space-y-1 pl-4 list-disc text-[#334E68]">
                                      {item.subItems.map((sub, sIdx) => (
                                        <li key={`${sec.id}-sub-${rIdx}-${sIdx}`}>
                                          {renderInlineMarkdown(sub)}
                                        </li>
                                      ))}
                                    </ul>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    );
                  })}
                </div>
              </section>
            ))
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3 border-t border-[#E2E8F0] bg-white flex items-center justify-between gap-3">
          <p className="text-[12px] text-[#64748B]">
            Chỉ hiển thị trong bảng điều khiển Phụ huynh · Dữ liệu đọc trực tiếp từ <code className="font-mono-num text-[#102A43]">PRIVACY.md</code>
          </p>
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 rounded-xl bg-[#102A43] hover:bg-[#1E3A5F] text-white text-[13px] font-semibold whitespace-nowrap shrink-0 cursor-pointer transition-colors"
          >
            Đóng
          </button>
        </div>
      </div>
    </div>
  );
}
