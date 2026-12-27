import { useEffect } from 'react';
import { RotateCcw, Server, Volume2, VolumeX, X } from 'lucide-react';
import { AnalysisMode } from '../types/security';

interface SettingsDialogProps {
  open: boolean;
  mode: AnalysisMode;
  soundEnabled: boolean;
  liveAiAvailable: boolean | null;
  onClose: () => void;
  onChangeMode: (mode: AnalysisMode) => void;
  onToggleSound: () => void;
  onResetAllProgress: () => void;
}

export function SettingsDialog({
  open,
  mode,
  soundEnabled,
  liveAiAvailable,
  onClose,
  onChangeMode,
  onToggleSound,
  onResetAllProgress,
}: SettingsDialogProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="settings-dialog-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="animate-defense-pop w-full max-w-md rounded-xl border border-white/[0.12] bg-[#0F1115] p-6">
        <div className="flex items-start justify-between gap-4 border-b border-white/[0.08] pb-4">
          <div>
            <h2
              id="settings-dialog-title"
              className="text-base font-semibold tracking-[-0.015em] text-white"
            >
              시연 및 분석 엔진 설정
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              발표 환경에 맞춰 데모 모드와 Live Gemini 연동을 전환하세요.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="설정 창 닫기"
            className="rounded-lg p-1.5 text-zinc-400 transition-colors hover:bg-white/[0.08] hover:text-white"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-5 space-y-5">
          {/* Analysis Engine Mode */}
          <div>
            <span className="block text-xs font-medium text-zinc-300">
              2차 AI 분석 모드
            </span>
            <div className="mt-2 grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => onChangeMode('demo')}
                className={`rounded-lg border px-3 py-2.5 text-left transition-colors ${
                  mode === 'demo'
                    ? 'border-white/40 bg-white/[0.1] text-white'
                    : 'border-white/[0.08] bg-[#07080A] text-zinc-400 hover:text-zinc-200'
                }`}
              >
                <div className="text-xs font-semibold">데모 모드 (권장)</div>
                <div className="mt-0.5 text-[11px] text-zinc-400">오프라인 즉시 응답</div>
              </button>
              <button
                type="button"
                onClick={() => onChangeMode('live')}
                className={`rounded-lg border px-3 py-2.5 text-left transition-colors ${
                  mode === 'live'
                    ? 'border-white/40 bg-white/[0.1] text-white'
                    : 'border-white/[0.08] bg-[#07080A] text-zinc-400 hover:text-zinc-200'
                }`}
              >
                <div className="text-xs font-semibold">Live AI (서버)</div>
                <div className="mt-0.5 text-[11px] text-zinc-400">Gemini API 호출</div>
              </button>
            </div>
          </div>

          {/* Server-side API Key Security Note (NO browser key input) */}
          <div className="rounded-lg border border-white/[0.08] bg-[#07080A] p-3.5">
            <div className="flex items-center gap-2 text-xs font-medium text-zinc-200">
              <Server className="h-4 w-4 text-zinc-400" aria-hidden="true" />
              서버 측 Gemini 보안 연동
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
              보안 원칙에 따라 API 키는 브라우저나 소스 코드에 저장되지 않으며, 서버의{' '}
              <code className="font-mono text-[11px] text-zinc-200">/api/analyze</code> 프록시 경로가{' '}
              <code className="font-mono text-[11px] text-zinc-200">GEMINI_API_KEY</code> 환경 변수를 안전하게 사용합니다.
            </p>
            <p className="mt-2 text-[11px] text-zinc-400">
              서버 환경 변수 상태:{' '}
              <span
                className={
                  liveAiAvailable === true
                    ? 'font-medium text-emerald-400'
                    : liveAiAvailable === false
                      ? 'font-medium text-amber-400'
                      : 'text-zinc-400'
                }
              >
                {liveAiAvailable === true
                  ? 'Live AI 사용 가능'
                  : liveAiAvailable === false
                    ? '키 미설정 (데모 모드 권장)'
                    : '확인 중...'}
              </span>
            </p>
          </div>

          {/* Sound Toggle */}
          <div className="flex items-center justify-between gap-4 border-t border-white/[0.08] pt-4">
            <div className="flex items-center gap-2.5">
              {soundEnabled ? (
                <Volume2 className="h-4 w-4 text-zinc-300" aria-hidden="true" />
              ) : (
                <VolumeX className="h-4 w-4 text-zinc-500" aria-hidden="true" />
              )}
              <div>
                <div className="text-xs font-medium text-white">방어 결과 효과음</div>
                <div className="text-[11px] text-zinc-500">SAFE · CRITICAL 전환 시 짧은 알림음</div>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={soundEnabled}
              onClick={onToggleSound}
              className={`relative h-6 w-11 rounded-full transition-colors ${
                soundEnabled ? 'bg-white' : 'bg-white/[0.15]'
              }`}
            >
              <span
                className={`block h-4.5 w-4.5 rounded-full bg-[#07080A] transition-transform ${
                  soundEnabled ? 'translate-x-[22px]' : 'translate-x-[3px]'
                }`}
              />
            </button>
          </div>

          {/* Reset Progress */}
          <div className="flex items-center justify-between gap-4 border-t border-white/[0.08] pt-4">
            <div>
              <div className="text-xs font-medium text-white">시뮬레이터 초기화</div>
              <div className="text-[11px] text-zinc-500">HP, 스테이지 완료 표시, 진단 코드를 초기화</div>
            </div>
            <button
              type="button"
              onClick={onResetAllProgress}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.12] px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:bg-white/[0.08] whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              초기화
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
