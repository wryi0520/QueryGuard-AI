import { useState } from 'react';
import { ArrowRight, Check, Copy, Terminal } from 'lucide-react';
import { AnalysisReport } from '../types/security';

interface ComparisonCardProps {
  report: AnalysisReport | null;
  onApplyFixToEditor: (fixedCode: string) => void;
}

export function ComparisonCard({ report, onApplyFixToEditor }: ComparisonCardProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    if (!report?.fixedCode) return;
    try {
      await navigator.clipboard.writeText(report.fixedCode);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  if (!report) {
    return (
      <section
        aria-label="예상 공격 페이로드 및 수정 전후 코드 비교"
        className="rounded-xl border border-white/[0.08] bg-[#0F1115] p-6"
      >
        <div className="py-10 text-center">
          <Terminal className="mx-auto h-7 w-7 text-zinc-600" aria-hidden="true" />
          <h3 className="mt-3 text-sm font-semibold text-zinc-200">
            분석 결과가 여기에 표시됩니다
          </h3>
          <p className="mt-1 text-xs text-zinc-500">
            예상 공격 페이로드, 침해 시나리오, 수정 전후 Prepared Statement 비교 코드를 확인할 수 있습니다.
          </p>
        </div>
      </section>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {/* Expected Attack Payload */}
      <section
        aria-label="예상 공격 페이로드"
        className="rounded-xl border border-white/[0.08] bg-[#0F1115] p-5"
      >
        <div className="flex items-center justify-between gap-3">
          <h3 className="text-sm font-semibold tracking-[-0.01em] text-white">
            예상 공격 페이로드
          </h3>
          <span className="text-xs text-zinc-400">
            {report.riskLevel === 'SAFE' ? '차단 시뮬레이션' : '공격 시뮬레이션'}
          </span>
        </div>

        <code className="mt-3 block overflow-x-auto rounded-lg border border-white/[0.07] bg-[#07080A] px-3.5 py-2.5 font-mono text-[13px] text-amber-300">
          {report.attackPayload}
        </code>

        <p className="mt-2.5 text-xs leading-relaxed text-zinc-300">
          {report.attackEffect}
        </p>

        {report.vulnerabilities.length > 0 && (
          <div className="mt-3.5 border-t border-white/[0.07] pt-3">
            <div className="text-xs font-medium text-zinc-400">탐지된 핵심 취약 요소</div>
            <ul className="mt-1.5 space-y-1 text-xs text-zinc-200">
              {report.vulnerabilities.map((v, i) => (
                <li key={i} className="flex items-baseline gap-2">
                  <span aria-hidden="true" className="text-red-400">·</span>
                  <span>{v}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* Before / After Code Comparison */}
      <section
        aria-label="수정 전후 코드 비교"
        className="rounded-xl border border-white/[0.08] bg-[#0F1115] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.07] pb-3.5">
          <div>
            <h3 className="text-sm font-semibold tracking-[-0.01em] text-white">
              수정 전후 코드 비교
            </h3>
            <p className="mt-0.5 text-xs text-zinc-400">
              {report.isPreparedStatement
                ? '이미 안전한 Prepared Statement 패턴이 적용되어 있습니다'
                : 'Prepared Statement로 코드와 데이터를 분리하세요'}
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-white/[0.03] px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-white/[0.08] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[#22C55E]" aria-hidden="true" />
                  복사됨
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  복사
                </>
              )}
            </button>
            {!report.isPreparedStatement && (
              <button
                type="button"
                onClick={() => onApplyFixToEditor(report.fixedCode)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#22C55E]/15 border border-[#22C55E]/35 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition-colors hover:bg-[#22C55E]/25 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400"
              >
                안전 코드 적용
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>

        <div className="mt-4 flex flex-col gap-3">
          {/* Before (Vulnerable) */}
          <div className="flex flex-col overflow-hidden rounded-lg border border-red-500/20 bg-[#07080A]">
            <div className="flex items-center justify-between border-b border-white/[0.06] px-3.5 py-2 text-[11px] font-medium text-red-300">
              <span>수정 전 · 취약 패턴</span>
            </div>
            <pre className="qg-scroll overflow-x-auto p-3.5 font-mono text-[12px] leading-[1.65] text-zinc-300">
              <code>{report.vulnerableCode}</code>
            </pre>
          </div>

          {/* After (Safe Prepared Statement) */}
          <div className="flex flex-col overflow-hidden rounded-lg border border-emerald-500/25 bg-[#07080A]">
            <div className="flex items-center justify-between border-b border-white/[0.06] px-3.5 py-2 text-[11px] font-medium text-emerald-300">
              <span>수정 후 · Prepared Statement</span>
            </div>
            <pre className="qg-scroll overflow-x-auto p-3.5 font-mono text-[12px] leading-[1.65] text-zinc-100">
              <code>{report.fixedCode}</code>
            </pre>
          </div>
        </div>

        <div className="mt-4 border-t border-white/[0.07] pt-3.5">
          <p className="text-xs leading-relaxed text-zinc-300">
            <span className="font-semibold text-white">핵심 원리: </span>
            {report.explanation}
          </p>
          {report.defenseChecklist.length > 0 && (
            <ul className="mt-2.5 grid grid-cols-1 gap-1.5 text-xs text-zinc-400">
              {report.defenseChecklist.map((item, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#22C55E]" aria-hidden="true" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>
    </div>
  );
}
