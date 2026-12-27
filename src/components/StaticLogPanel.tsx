import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import { StaticScanResult, StaticSeverity } from '../types/security';

interface StaticLogPanelProps {
  staticResult: StaticScanResult | null;
}

const SEVERITY_STYLE: Record<
  StaticSeverity,
  { label: string; color: string; Icon: typeof ShieldAlert }
> = {
  HIGH: { label: 'HIGH', color: '#EF4444', Icon: ShieldAlert },
  MEDIUM: { label: 'WARN', color: '#F59E0B', Icon: AlertTriangle },
  LOW: { label: 'NOTE', color: '#60A5FA', Icon: Info },
  PASS: { label: 'PASS', color: '#22C55E', Icon: CheckCircle2 },
};

export function StaticLogPanel({ staticResult }: StaticLogPanelProps) {
  return (
    <section
      aria-label="1차 정적 검사 로그"
      className="rounded-xl border border-white/[0.08] bg-[#0F1115] p-5"
    >
      <div className="flex items-center justify-between gap-4 border-b border-white/[0.07] pb-3">
        <div>
          <h2 className="text-sm font-semibold tracking-[-0.01em] text-white">
            1차 정적 검사 로그
          </h2>
          <p className="mt-0.5 text-xs text-zinc-400">
            정규식 기반 문자열 결합 · 직접 변수 삽입 즉시 탐지
          </p>
        </div>
        {staticResult && (
          <div className="flex items-center gap-2 text-xs text-zinc-400 font-mono tabular-nums whitespace-nowrap shrink-0">
            <span>{staticResult.scannedLines}줄</span>
            <span aria-hidden="true">·</span>
            <span>{staticResult.elapsedMs}ms</span>
          </div>
        )}
      </div>

      {!staticResult ? (
        <div className="py-8 text-center text-sm text-zinc-500">
          코드를 입력하고 <span className="text-zinc-300 font-medium">보안 진단 실행</span>을 누르면 정적 패턴 검사 로그가 즉시 표시됩니다.
        </div>
      ) : (
        <ul className="qg-scroll mt-3 max-h-[260px] divide-y divide-white/[0.06] overflow-y-auto pr-1">
          {staticResult.findings.map((finding) => {
            const style = SEVERITY_STYLE[finding.severity];
            const Icon = style.Icon;
            return (
              <li key={finding.id} className="py-3 first:pt-1 last:pb-1">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <Icon
                      className="mt-0.5 h-4 w-4 shrink-0"
                      style={{ color: style.color }}
                      aria-hidden="true"
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                        <span
                          className="font-mono text-xs font-semibold"
                          style={{ color: style.color }}
                        >
                          {style.label}
                        </span>
                        <span className="text-xs text-zinc-500 font-mono">
                          {finding.ruleId}
                        </span>
                        <span aria-hidden="true" className="text-zinc-600">·</span>
                        <span className="text-xs font-medium text-zinc-100">
                          {finding.title}
                        </span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-zinc-400">
                        {finding.detail}
                      </p>
                      {finding.snippet && (
                        <code className="mt-1.5 block truncate rounded bg-[#07080A] px-2.5 py-1.5 font-mono text-[11px] text-zinc-300">
                          {finding.snippet}
                        </code>
                      )}
                    </div>
                  </div>

                  <span className="shrink-0 font-mono text-[11px] text-zinc-500 tabular-nums">
                    L{finding.line}
                  </span>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
