import { useState } from 'react';
import { ArrowUpRight, Trash2 } from 'lucide-react';
import { RiskLevel, ScanHistoryItem } from '../types/security';
import { getRiskMeta } from '../utils/securityEngine';

interface HistoryViewProps {
  items: ScanHistoryItem[];
  onLoadItem: (item: ScanHistoryItem) => void;
  onClearHistory: () => void;
}

type FilterOption = 'ALL' | RiskLevel;

export function HistoryView({ items, onLoadItem, onClearHistory }: HistoryViewProps) {
  const [filter, setFilter] = useState<FilterOption>('ALL');

  const filtered = filter === 'ALL' ? items : items.filter((it) => it.riskLevel === filter);

  return (
    <div className="mx-auto max-w-[1160px] py-8 sm:py-10">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/[0.08] pb-5">
        <div>
          <h1 className="text-2xl font-bold tracking-[-0.025em] text-white">진단 기록</h1>
          <p className="mt-1 text-xs text-zinc-400">
            이 브라우저(localStorage)에 자동 저장된 보안 진단 이력입니다. 항목을 눌러 워크벤치로 불러올 수 있습니다.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label="위험도 필터"
            className="flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#0F1115] p-1"
          >
            {(['ALL', 'CRITICAL', 'WARNING', 'SAFE'] as FilterOption[]).map((opt) => (
              <button
                key={opt}
                type="button"
                onClick={() => setFilter(opt)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  filter === opt
                    ? 'bg-white text-[#07080A]'
                    : 'text-zinc-400 hover:text-white'
                }`}
              >
                {opt === 'ALL' ? '전체' : opt}
              </button>
            ))}
          </div>

          {items.length > 0 && (
            <button
              type="button"
              onClick={onClearHistory}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-[#0F1115] px-3 py-2 text-xs font-medium text-zinc-300 transition-colors hover:border-red-500/40 hover:text-red-300 whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              기록 비우기
            </button>
          )}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="mt-8 rounded-xl border border-white/[0.08] bg-[#0F1115] py-16 text-center">
          <p className="text-sm font-medium text-zinc-300">
            {items.length === 0
              ? '아직 저장된 진단 기록이 없습니다.'
              : '선택한 위험도 조건에 해당하는 기록이 없습니다.'}
          </p>
          <p className="mt-1 text-xs text-zinc-500">
            진단 워크벤치에서 코드를 검사하면 결과가 자동으로 추가됩니다.
          </p>
        </div>
      ) : (
        <div className="mt-6 overflow-x-auto rounded-xl border border-white/[0.08] bg-[#0F1115]">
          <table className="w-full min-w-[640px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-white/[0.08] text-zinc-400">
                <th className="px-4 py-3 font-medium">위험도</th>
                <th className="px-4 py-3 font-medium">스테이지</th>
                <th className="px-4 py-3 font-medium">진단 요약</th>
                <th className="px-4 py-3 font-medium">모드</th>
                <th className="px-4 py-3 text-right font-medium">점수</th>
                <th className="px-4 py-3 text-right font-medium">시각</th>
                <th className="px-4 py-3 text-right font-medium">불러오기</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {filtered.map((item) => {
                const meta = getRiskMeta(item.riskLevel);
                return (
                  <tr
                    key={item.id}
                    className="transition-colors hover:bg-white/[0.03]"
                  >
                    <td
                      className="px-4 py-3 font-mono font-semibold whitespace-nowrap"
                      style={{ color: meta.color }}
                    >
                      {meta.label}
                    </td>
                    <td className="px-4 py-3 text-zinc-300 whitespace-nowrap">
                      {item.stageLabel}
                    </td>
                    <td className="max-w-[300px] truncate px-4 py-3 text-zinc-100">
                      {item.title}
                    </td>
                    <td className="px-4 py-3 text-zinc-400 whitespace-nowrap">
                      {item.source === 'gemini' ? 'Live AI' : '데모 JSON'}
                    </td>
                    <td className="px-4 py-3 text-right font-mono font-semibold text-white tabular-nums whitespace-nowrap">
                      {item.score}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-zinc-400 tabular-nums whitespace-nowrap">
                      {item.createdAt}
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onLoadItem(item)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-zinc-300 hover:text-white"
                      >
                        열기
                        <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
