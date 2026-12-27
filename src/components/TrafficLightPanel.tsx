import { AlertTriangle, ShieldAlert, ShieldCheck } from 'lucide-react';
import { RiskLevel } from '../types/security';
import { getRiskMeta } from '../utils/securityEngine';

interface TrafficLightPanelProps {
  riskLevel: RiskLevel | null;
  score: number | null;
  hp: number;
  hpDelta: number | null;
  isScanning: boolean;
  headline: string;
  summary: string;
  sourceLabel?: string;
  defenseSuccess: boolean;
  hitAnimate: boolean;
}

export function TrafficLightPanel({
  riskLevel,
  score,
  hp,
  hpDelta,
  isScanning,
  headline,
  summary,
  sourceLabel,
  defenseSuccess,
  hitAnimate,
}: TrafficLightPanelProps) {
  const meta = riskLevel ? getRiskMeta(riskLevel) : null;
  const hpColor = hp >= 80 ? '#22C55E' : hp >= 45 ? '#F59E0B' : '#EF4444';

  const lights: { level: RiskLevel; label: string; color: string; glow: string }[] = [
    {
      level: 'SAFE',
      label: 'SAFE',
      color: '#22C55E',
      glow: '0 0 24px rgba(34, 197, 94, 0.55)',
    },
    {
      level: 'WARNING',
      label: 'WARNING',
      color: '#F59E0B',
      glow: '0 0 24px rgba(245, 158, 11, 0.5)',
    },
    {
      level: 'CRITICAL',
      label: 'CRITICAL',
      color: '#EF4444',
      glow: '0 0 24px rgba(239, 68, 68, 0.58)',
    },
  ];

  const renderRiskIcon = () => {
    if (riskLevel === 'SAFE') return <ShieldCheck className="h-5 w-5 text-[#22C55E]" aria-hidden="true" />;
    if (riskLevel === 'WARNING') return <AlertTriangle className="h-5 w-5 text-[#F59E0B]" aria-hidden="true" />;
    if (riskLevel === 'CRITICAL') return <ShieldAlert className="h-5 w-5 text-[#EF4444]" aria-hidden="true" />;
    return <ShieldCheck className="h-5 w-5 text-zinc-500" aria-hidden="true" />;
  };

  return (
    <section
      aria-label="위험도 신호등 및 방어 HP"
      className={`rounded-xl border border-white/[0.08] bg-[#0F1115] p-5 sm:p-6 ${
        hitAnimate ? 'animate-hit-shake' : ''
      }`}
    >
      {/* Top Row: Traffic Light Signal + Score */}
      <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-4">
          {/* Hardware-inspired Three-Color Signal Housing */}
          <div
            role="status"
            aria-label={
              riskLevel
                ? `현재 위험도 ${meta?.label} ${meta?.korean}`
                : '진단 대기 중'
            }
            className={`flex items-center gap-2.5 rounded-xl border border-white/[0.1] bg-[#07080A] px-3.5 py-2.5 ${
              riskLevel === 'CRITICAL' ? 'animate-critical-ring' : ''
            }`}
          >
            {lights.map((light) => {
              const active = !isScanning && riskLevel === light.level;
              return (
                <div
                  key={light.level}
                  className="flex flex-col items-center gap-1"
                  title={`${light.label}`}
                >
                  <span
                    className="block h-5 w-5 rounded-full border border-white/[0.1] transition-all duration-200"
                    style={{
                      backgroundColor: active ? light.color : 'rgba(255,255,255,0.06)',
                      boxShadow: active ? light.glow : 'none',
                      opacity: active ? 1 : 0.45,
                    }}
                  />
                </div>
              );
            })}
          </div>

          <div className="min-w-0">
            <div className="flex items-center gap-2">
              {renderRiskIcon()}
              <span
                className="text-lg font-bold tracking-[-0.02em] sm:text-xl"
                style={{ color: isScanning ? '#E4E4E7' : meta ? meta.color : '#A1A1AA' }}
              >
                {isScanning
                  ? '정밀 분석 중...'
                  : riskLevel
                    ? `${meta?.label} · ${meta?.korean}`
                    : '진단 대기'}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-zinc-400">
              {sourceLabel || '보안 진단 실행 버튼을 눌러 결과를 확인하세요'}
            </p>
          </div>
        </div>

        {/* Security Score */}
        <div className="flex items-baseline gap-1.5 sm:flex-col sm:items-end sm:gap-0">
          <span className="text-xs font-medium text-zinc-400">보안 점수</span>
          <div className="flex items-baseline gap-1 font-mono tabular-nums">
            <span
              data-testid="security-score"
              className="text-4xl font-bold tracking-[-0.04em] text-white sm:text-5xl"
            >
              {isScanning ? '--' : score !== null ? score : '--'}
            </span>
            <span className="text-sm text-zinc-500">/100</span>
          </div>
        </div>
      </div>

      {/* Headline & Summary */}
      <div className="mt-5 border-t border-white/[0.07] pt-4">
        <h2
          className="text-base font-semibold tracking-[-0.015em] text-white sm:text-lg"
          style={{ textWrap: 'balance' }}
        >
          {headline}
        </h2>
        <p className="mt-1.5 text-sm leading-relaxed text-zinc-300">{summary}</p>
      </div>

      {/* Game Defense HP Gauge */}
      <div className="mt-5 border-t border-white/[0.07] pt-4">
        <div className="mb-2 flex items-center justify-between text-xs">
          <div className="flex items-center gap-2 text-zinc-300">
            <span className="font-medium">시스템 방어 HP</span>
            {hpDelta !== null && hpDelta !== 0 && (
              <span
                className="font-mono font-semibold tabular-nums"
                style={{ color: hpDelta > 0 ? '#22C55E' : '#EF4444' }}
              >
                {hpDelta > 0 ? `+${hpDelta} 회복` : `${hpDelta} 피해`}
              </span>
            )}
          </div>
          <span
            data-testid="hp-value"
            className="font-mono font-semibold tabular-nums text-white"
          >
            {hp} / 100
          </span>
        </div>
        <div
          className="h-2.5 w-full overflow-hidden rounded-full bg-white/[0.08]"
          role="progressbar"
          aria-label="시스템 방어 HP"
          aria-valuenow={hp}
          aria-valuemin={0}
          aria-valuemax={100}
        >
          <div
            className="h-full rounded-full transition-all duration-500 ease-out"
            style={{
              width: `${hp}%`,
              backgroundColor: hpColor,
            }}
          />
        </div>
      </div>

      {/* Defense Success Banner */}
      {defenseSuccess && !isScanning && (
        <div
          data-testid="defense-success-banner"
          className="animate-defense-pop mt-4 flex items-center justify-between gap-3 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-3"
        >
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 shrink-0 text-[#22C55E]" aria-hidden="true" />
            <div>
              <p className="text-sm font-semibold text-emerald-300">
                방어 성공 — 안전한 Prepared Statement 확인됨
              </p>
              <p className="text-xs text-emerald-200/80">
                시스템 HP가 100으로 회복되었으며 현재 스테이지 방어를 통과했습니다.
              </p>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
