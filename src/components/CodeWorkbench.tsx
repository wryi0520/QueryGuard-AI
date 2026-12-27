import { useRef } from 'react';
import { Check, Loader2, Play, RotateCcw, Sparkles } from 'lucide-react';
import { STAGES, STAGE3_PRESETS } from '../data/stages';
import { StageDefinition, StageId } from '../types/security';

interface CodeWorkbenchProps {
  activeStage: StageDefinition;
  clearedStages: Record<StageId, boolean>;
  code: string;
  isScanning: boolean;
  isAlreadySafe?: boolean;
  onSelectStage: (stageId: StageId) => void;
  onChangeCode: (nextCode: string) => void;
  onApplyPreset: (code: string) => void;
  onResetStage: () => void;
  onApplyReferenceFix: () => void;
  onRunDiagnosis: () => void;
}

export function CodeWorkbench({
  activeStage,
  clearedStages,
  code,
  isScanning,
  isAlreadySafe = false,
  onSelectStage,
  onChangeCode,
  onApplyPreset,
  onResetStage,
  onApplyReferenceFix,
  onRunDiagnosis,
}: CodeWorkbenchProps) {
  const gutterRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const lineCount = Math.max(1, code.split('\n').length);

  const handleScroll = () => {
    if (gutterRef.current && textareaRef.current) {
      gutterRef.current.scrollTop = textareaRef.current.scrollTop;
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      if (!isScanning) onRunDiagnosis();
    }
  };

  return (
    <section
      aria-label="스테이지 선택 및 코드 입력 에디터"
      className="flex flex-col gap-4"
    >
      {/* Stage Selector Segmented Buttons */}
      <div
        role="tablist"
        aria-label="방어 시뮬레이터 스테이지"
        className="grid grid-cols-1 gap-2 sm:grid-cols-3"
      >
        {STAGES.map((stage) => {
          const isActive = activeStage.id === stage.id;
          const isCleared = clearedStages[stage.id];
          return (
            <button
              key={stage.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => onSelectStage(stage.id)}
              className={`flex items-center justify-between gap-2 rounded-xl border px-3.5 py-3 text-left transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400 ${
                isActive
                  ? 'border-white/30 bg-[#15181F] text-white'
                  : 'border-white/[0.08] bg-[#0F1115] text-zinc-400 hover:border-white/[0.16] hover:text-zinc-200'
              }`}
            >
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-zinc-400 whitespace-nowrap">
                  {stage.shortLabel}
                </div>
                <div className="mt-0.5 truncate text-xs font-semibold sm:text-[13px]">
                  {stage.title}
                </div>
              </div>
              {isCleared && (
                <span
                  aria-label="방어 성공 완료"
                  className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-emerald-500/15 text-[#22C55E]"
                >
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Main Editor Surface */}
      <div className="rounded-xl border border-white/[0.08] bg-[#0F1115] overflow-hidden">
        {/* Stage Header & Helper Controls */}
        <div className="flex flex-col gap-3 border-b border-white/[0.07] px-5 py-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
                <span>{activeStage.shortLabel}</span>
                <span aria-hidden="true">·</span>
                <span>{activeStage.language}</span>
              </div>
              <h1 className="mt-1 text-lg font-semibold tracking-[-0.02em] text-white">
                {activeStage.title}
              </h1>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={onResetStage}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.1] bg-white/[0.03] px-3 py-1.5 text-xs font-medium text-zinc-300 transition-colors hover:bg-white/[0.08] hover:text-white whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                초기화
              </button>
              <button
                type="button"
                onClick={onApplyReferenceFix}
                disabled={isAlreadySafe}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400 ${
                  isAlreadySafe
                    ? 'cursor-default border-white/[0.08] bg-white/[0.03] text-zinc-500'
                    : 'border-emerald-500/25 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                }`}
              >
                <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                {isAlreadySafe ? '패치 적용됨' : '추천 패치 적용'}
              </button>
            </div>
          </div>

          <p className="text-xs leading-relaxed text-zinc-400">
            {activeStage.objective}
          </p>

          {activeStage.id === 'stage3' && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1">
              {STAGE3_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => onApplyPreset(preset.code)}
                  className="rounded-md border border-white/[0.09] bg-[#07080A] px-2.5 py-1 text-[11px] font-medium text-zinc-300 transition-colors hover:border-white/25 hover:text-white whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
                >
                  {preset.label}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Code Input Area with Line Numbers */}
        <div className="relative flex bg-[#07080A]">
          <div
            ref={gutterRef}
            aria-hidden="true"
            className="hidden select-none overflow-hidden border-r border-white/[0.06] py-4 pl-3 pr-3 text-right font-mono text-[13px] leading-[1.65] text-zinc-600 tabular-nums sm:block"
            style={{ width: 46, height: 300 }}
          >
            {Array.from({ length: lineCount }, (_, idx) => (
              <div key={idx}>{idx + 1}</div>
            ))}
          </div>
          <textarea
            ref={textareaRef}
            id="sql-code-editor"
            aria-label="진단할 SQL 코드 입력"
            value={code}
            onChange={(e) => onChangeCode(e.target.value)}
            onScroll={handleScroll}
            onKeyDown={handleKeyDown}
            spellCheck={false}
            wrap="off"
            autoCapitalize="off"
            autoComplete="off"
            autoCorrect="off"
            placeholder="진단할 SQL 쿼리 코드를 여기에 붙여넣으세요..."
            className="qg-scroll w-full resize-none overflow-x-auto whitespace-pre bg-transparent px-4 py-4 font-mono text-[13px] leading-[1.65] text-[#F1F5F9] placeholder:text-zinc-600 focus:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-blue-400/60"
            style={{ height: 300 }}
          />
        </div>

        {/* Primary Action Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.07] bg-[#0F1115] px-5 py-3.5">
          <div className="text-xs text-zinc-500">
            단축키 <kbd className="rounded border border-white/[0.12] bg-[#07080A] px-1.5 py-0.5 font-mono text-[11px] text-zinc-300">Ctrl+Enter</kbd> 로 빠른 진단
          </div>

          <button
            type="button"
            onClick={onRunDiagnosis}
            disabled={isScanning}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-[#F5F6F8] px-5 py-2.5 text-sm font-semibold text-[#07080A] transition-all duration-150 hover:bg-white active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-60 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                진단 실행 중...
              </>
            ) : (
              <>
                <Play className="h-4 w-4 fill-current" aria-hidden="true" />
                보안 진단 실행
              </>
            )}
          </button>
        </div>
      </div>
    </section>
  );
}
