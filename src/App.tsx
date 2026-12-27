import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertCircle } from 'lucide-react';
import { STAGES } from './data/stages';
import {
  AnalysisMode,
  AnalysisReport,
  ScanHistoryItem,
  StageId,
  StaticScanResult,
} from './types/security';
import {
  analyzeStaticCode,
  computeNextHp,
  evaluateDemoAnalysis,
} from './utils/securityEngine';
import { playDefenseSound } from './utils/sound';
import { ActiveView, Header } from './components/Header';
import { CodeWorkbench } from './components/CodeWorkbench';
import { StaticLogPanel } from './components/StaticLogPanel';
import { TrafficLightPanel } from './components/TrafficLightPanel';
import { ComparisonCard } from './components/ComparisonCard';
import { DefenseGuideView } from './components/DefenseGuideView';
import { HistoryView } from './components/HistoryView';
import { SettingsDialog } from './components/SettingsDialog';

const STORAGE_KEYS = {
  history: 'queryguard_history_v1',
  cleared: 'queryguard_cleared_v1',
  sound: 'queryguard_sound_v1',
};

const DEFAULT_CLEARED: Record<StageId, boolean> = {
  stage1: false,
  stage2: false,
  stage3: false,
};

function readJsonStorage<T>(key: string, fallback: T): T {
  if (typeof window === 'undefined') return fallback;
  try {
    const raw = window.localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function buildInitialState() {
  const stage = STAGES[0];
  const staticRes = analyzeStaticCode(stage.initialCode);
  const report = evaluateDemoAnalysis(stage.initialCode, stage.id, staticRes);
  return { stage, staticRes, report };
}

export default function App() {
  const initial = useMemo(() => buildInitialState(), []);

  const [activeView, setActiveView] = useState<ActiveView>('workbench');
  const [stageId, setStageId] = useState<StageId>(initial.stage.id);
  const [codeByStage, setCodeByStage] = useState<Record<StageId, string>>({
    stage1: STAGES[0].initialCode,
    stage2: STAGES[1].initialCode,
    stage3: STAGES[2].initialCode,
  });

  const [mode, setMode] = useState<AnalysisMode>('demo');
  const [liveAiAvailable, setLiveAiAvailable] = useState<boolean | null>(null);
  const [soundEnabled, setSoundEnabled] = useState<boolean>(() =>
    readJsonStorage(STORAGE_KEYS.sound, true)
  );
  const [settingsOpen, setSettingsOpen] = useState(false);

  const [staticResult, setStaticResult] = useState<StaticScanResult | null>(
    initial.staticRes
  );
  const [report, setReport] = useState<AnalysisReport | null>(initial.report);
  const [isScanning, setIsScanning] = useState(false);
  const [liveError, setLiveError] = useState<string | null>(null);

  const [hp, setHp] = useState<number>(52);
  const [hpDelta, setHpDelta] = useState<number | null>(null);
  const [defenseSuccess, setDefenseSuccess] = useState(false);
  const [hitAnimate, setHitAnimate] = useState(false);
  const [clearedStages, setClearedStages] = useState<Record<StageId, boolean>>(() =>
    readJsonStorage(STORAGE_KEYS.cleared, DEFAULT_CLEARED)
  );
  const [history, setHistory] = useState<ScanHistoryItem[]>(() =>
    readJsonStorage(STORAGE_KEYS.history, [])
  );

  const timerRef = useRef<number | null>(null);

  const activeStage = useMemo(
    () => STAGES.find((s) => s.id === stageId) ?? STAGES[0],
    [stageId]
  );
  const currentCode = codeByStage[stageId];
  const clearedCount = useMemo(
    () => Object.values(clearedStages).filter(Boolean).length,
    [clearedStages]
  );

  useEffect(() => {
    fetch('/api/health')
      .then((res) => res.json())
      .then((data) => {
        if (typeof data?.liveAiAvailable === 'boolean') {
          setLiveAiAvailable(data.liveAiAvailable);
        }
      })
      .catch(() => {
        setLiveAiAvailable(false);
      });
  }, []);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.history, JSON.stringify(history));
    } catch {
      // ignore quota errors
    }
  }, [history]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.cleared, JSON.stringify(clearedStages));
    } catch {
      // ignore quota errors
    }
  }, [clearedStages]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.sound, JSON.stringify(soundEnabled));
    } catch {
      // ignore quota errors
    }
  }, [soundEnabled]);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const commitReport = useCallback(
    (
      nextReport: AnalysisReport,
      targetStageId: StageId,
      targetCode: string
    ) => {
      const targetStage = STAGES.find((s) => s.id === targetStageId) ?? STAGES[0];
      const hadPrevVuln = report !== null && report.riskLevel !== 'SAFE';
      const transition = computeNextHp(hp, nextReport.riskLevel, hadPrevVuln);

      setReport(nextReport);
      setHp(transition.nextHp);
      setHpDelta(transition.delta);
      setDefenseSuccess(transition.defenseSuccess);

      if (nextReport.riskLevel === 'SAFE') {
        playDefenseSound('safe', soundEnabled);
        setClearedStages((prev) => ({ ...prev, [targetStageId]: true }));
        setHitAnimate(false);
      } else if (nextReport.riskLevel === 'WARNING') {
        playDefenseSound('warning', soundEnabled);
        setHitAnimate(false);
      } else {
        playDefenseSound('critical', soundEnabled);
        setHitAnimate(false);
        window.requestAnimationFrame(() => setHitAnimate(true));
      }

      const timeStr = new Date().toTimeString().slice(0, 8);
      const entry: ScanHistoryItem = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        stageId: targetStageId,
        stageLabel: targetStage.shortLabel,
        code: targetCode,
        riskLevel: nextReport.riskLevel,
        score: nextReport.score,
        title: nextReport.title,
        source: nextReport.source,
        createdAt: timeStr,
      };
      setHistory((prev) => [entry, ...prev].slice(0, 25));
    },
    [hp, report, soundEnabled]
  );

  const runDiagnosis = useCallback(
    async (overrideCode?: string, overrideStageId?: StageId) => {
      const targetStageId = overrideStageId ?? stageId;
      const targetCode = overrideCode ?? codeByStage[targetStageId];

      setLiveError(null);
      setIsScanning(true);

      // Step 1: Instant regex-based static inspection
      const staticRes = analyzeStaticCode(targetCode);
      setStaticResult(staticRes);

      if (mode === 'demo') {
        if (timerRef.current !== null) {
          window.clearTimeout(timerRef.current);
        }
        timerRef.current = window.setTimeout(() => {
          const demoReport = evaluateDemoAnalysis(targetCode, targetStageId, staticRes);
          commitReport(demoReport, targetStageId, targetCode);
          setIsScanning(false);
        }, 280);
        return;
      }

      // Step 2: Live Gemini API call via server-side proxy
      try {
        const response = await fetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            code: targetCode,
            stageId: targetStageId,
            staticFindings: staticRes.findings,
          }),
        });
        const data = await response.json();
        if (!response.ok) {
          throw new Error(data?.error || `요청 실패 (HTTP ${response.status})`);
        }
        commitReport(data as AnalysisReport, targetStageId, targetCode);
      } catch (err: unknown) {
        const message =
          err instanceof Error
            ? err.message
            : '서버 AI 분석 요청 중 오류가 발생했습니다.';
        setLiveError(message);
        playDefenseSound('warning', soundEnabled);
      } finally {
        setIsScanning(false);
      }
    },
    [codeByStage, commitReport, mode, soundEnabled, stageId]
  );

  const handleSelectStage = (nextId: StageId) => {
    setStageId(nextId);
    setLiveError(null);
    const nextCode = codeByStage[nextId];
    const nextStatic = analyzeStaticCode(nextCode);
    setStaticResult(nextStatic);
    const previewReport = evaluateDemoAnalysis(nextCode, nextId, nextStatic);
    setReport(previewReport);
    setDefenseSuccess(previewReport.riskLevel === 'SAFE');
    setHpDelta(null);
    setHitAnimate(false);
  };

  const handleChangeCode = (nextCode: string) => {
    setCodeByStage((prev) => ({ ...prev, [stageId]: nextCode }));
  };

  const handleApplyPreset = (presetCode: string) => {
    setCodeByStage((prev) => ({ ...prev, stage3: presetCode }));
    setLiveError(null);
    const nextStatic = analyzeStaticCode(presetCode);
    setStaticResult(nextStatic);
    setDefenseSuccess(false);
  };

  const handleResetStage = () => {
    const starter = activeStage.initialCode;
    setCodeByStage((prev) => ({ ...prev, [stageId]: starter }));
    setLiveError(null);
    const nextStatic = analyzeStaticCode(starter);
    setStaticResult(nextStatic);
    setReport(evaluateDemoAnalysis(starter, stageId, nextStatic));
    setDefenseSuccess(false);
    setHp(52);
    setHpDelta(null);
  };

  const handleApplyFixToEditor = (fixedCode: string) => {
    setCodeByStage((prev) => ({ ...prev, [stageId]: fixedCode }));
    runDiagnosis(fixedCode, stageId);
  };

  const handleLoadHistoryItem = (item: ScanHistoryItem) => {
    setStageId(item.stageId);
    setCodeByStage((prev) => ({ ...prev, [item.stageId]: item.code }));
    setActiveView('workbench');
    const nextStatic = analyzeStaticCode(item.code);
    setStaticResult(nextStatic);
    setReport(evaluateDemoAnalysis(item.code, item.stageId, nextStatic));
    setDefenseSuccess(item.riskLevel === 'SAFE');
    setHpDelta(null);
  };

  const handleResetAllProgress = () => {
    setClearedStages(DEFAULT_CLEARED);
    setCodeByStage({
      stage1: STAGES[0].initialCode,
      stage2: STAGES[1].initialCode,
      stage3: STAGES[2].initialCode,
    });
    setStageId('stage1');
    const res = analyzeStaticCode(STAGES[0].initialCode);
    setStaticResult(res);
    setReport(evaluateDemoAnalysis(STAGES[0].initialCode, 'stage1', res));
    setHp(52);
    setHpDelta(null);
    setDefenseSuccess(false);
    setLiveError(null);
    setSettingsOpen(false);
  };

  const sourceLabel = report
    ? report.source === 'gemini'
      ? `2차 Gemini Live 분석 (${report.modelName ?? 'gemini-helium'})`
      : '2차 데모 JSON 분석 (오프라인 안정 시연 모드)'
    : undefined;

  return (
    <div className="min-h-screen bg-[#07080A] text-[#F5F6F8]">
      <Header
        activeView={activeView}
        onChangeView={setActiveView}
        onOpenSettings={() => setSettingsOpen(true)}
      />

      {/* Mobile View Navigation */}
      <nav
        aria-label="모바일 메뉴"
        className="flex border-b border-white/[0.08] bg-[#0B0D11] px-4 py-2 gap-1 sm:hidden"
      >
        {(
          [
            { id: 'workbench', label: '진단 워크벤치' },
            { id: 'guide', label: '방어 원리' },
            { id: 'history', label: '진단 기록' },
          ] as { id: ActiveView; label: string }[]
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setActiveView(item.id)}
            className={`flex-1 rounded-md py-2 text-xs font-medium whitespace-nowrap ${
              activeView === item.id
                ? 'bg-white text-[#07080A]'
                : 'text-zinc-400 hover:text-white'
            }`}
          >
            {item.label}
          </button>
        ))}
      </nav>

      <main className="mx-auto max-w-[1440px] px-4 pb-14 pt-5 sm:px-6 lg:px-8">
        {activeView === 'workbench' && (
          <>
            {/* Compact Keynote Context & Demo Mode Toggle Strip */}
            <div className="mb-5 flex flex-col gap-3 border-b border-white/[0.07] pb-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-col gap-0.5 text-xs text-zinc-400 sm:flex-row sm:items-center sm:gap-2.5">
                <span className="font-medium text-zinc-200">
                  광운인공지능고등학교 인공지능소프트웨어과
                </span>
                <span aria-hidden="true" className="hidden sm:inline">·</span>
                <div className="flex items-center gap-2">
                  <span>코딩파티 출품작</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums text-zinc-300">
                    방어 완료 {clearedCount}/3
                  </span>
                </div>
              </div>

              {/* Demo Mode Toggle (Default ON for zero-downtime presentation) */}
              <div className="flex items-center gap-3 shrink-0">
                <span className="text-xs text-zinc-400 whitespace-nowrap">
                  {mode === 'demo' ? '데모 모드 활성' : 'Live Gemini 모드'}
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={mode === 'demo'}
                  aria-label="데모 모드 토글"
                  onClick={() => {
                    setMode((prev) => (prev === 'demo' ? 'live' : 'demo'));
                    setLiveError(null);
                  }}
                  className={`relative h-6 w-11 rounded-full transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400 ${
                    mode === 'demo' ? 'bg-emerald-500' : 'bg-white/[0.16]'
                  }`}
                >
                  <span
                    className={`block h-4.5 w-4.5 rounded-full bg-white transition-transform duration-150 ${
                      mode === 'demo' ? 'translate-x-[22px]' : 'translate-x-[3px]'
                    }`}
                  />
                </button>
              </div>
            </div>

            {/* Live AI Error Alert (never silently masks failure) */}
            {liveError && (
              <div
                role="alert"
                className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-200"
              >
                <div className="flex items-center gap-2.5">
                  <AlertCircle className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
                  <span>{liveError}</span>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setMode('demo');
                    setLiveError(null);
                  }}
                  className="rounded-md bg-white px-3 py-1.5 text-xs font-semibold text-[#07080A] hover:bg-zinc-200 whitespace-nowrap shrink-0"
                >
                  데모 모드로 전환
                </button>
              </div>
            )}

            {/* Main Two-Column SOC Workbench */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 lg:items-start">
              {/* Left Column: Stage Buttons + Code Editor + 1st Static Scan Log */}
              <div className="flex flex-col gap-5 lg:col-span-6">
                <CodeWorkbench
                  activeStage={activeStage}
                  clearedStages={clearedStages}
                  code={currentCode}
                  isScanning={isScanning}
                  isAlreadySafe={Boolean(report?.isPreparedStatement && report.riskLevel === 'SAFE')}
                  onSelectStage={handleSelectStage}
                  onChangeCode={handleChangeCode}
                  onApplyPreset={handleApplyPreset}
                  onResetStage={handleResetStage}
                  onApplyReferenceFix={() =>
                    handleApplyFixToEditor(activeStage.referenceFix)
                  }
                  onRunDiagnosis={() => runDiagnosis()}
                />

                <StaticLogPanel staticResult={staticResult} />
              </div>

              {/* Right Column: Traffic Light + Score + HP + Attack Payload + Before/After Diff */}
              <div className="flex flex-col gap-5 lg:col-span-6">
                <TrafficLightPanel
                  riskLevel={report?.riskLevel ?? null}
                  score={report?.score ?? null}
                  hp={hp}
                  hpDelta={hpDelta}
                  isScanning={isScanning}
                  headline={
                    report?.title ?? '보안 진단 대기 중'
                  }
                  summary={
                    report?.summary ??
                    '좌측 에디터에서 코드를 확인한 뒤 보안 진단 실행 버튼을 누르세요.'
                  }
                  sourceLabel={sourceLabel}
                  defenseSuccess={defenseSuccess}
                  hitAnimate={hitAnimate}
                />

                <ComparisonCard
                  report={report}
                  onApplyFixToEditor={handleApplyFixToEditor}
                />
              </div>
            </div>
          </>
        )}

        {activeView === 'guide' && <DefenseGuideView />}

        {activeView === 'history' && (
          <HistoryView
            items={history}
            onLoadItem={handleLoadHistoryItem}
            onClearHistory={() => setHistory([])}
          />
        )}
      </main>

      <footer className="border-t border-white/[0.06] py-6 text-center text-xs text-zinc-500">
        QueryGuard AI · 광운인공지능고등학교 인공지능소프트웨어과 코딩파티 제출작
      </footer>

      <SettingsDialog
        open={settingsOpen}
        mode={mode}
        soundEnabled={soundEnabled}
        liveAiAvailable={liveAiAvailable}
        onClose={() => setSettingsOpen(false)}
        onChangeMode={(nextMode) => {
          setMode(nextMode);
          setLiveError(null);
        }}
        onToggleSound={() => setSoundEnabled((prev) => !prev)}
        onResetAllProgress={handleResetAllProgress}
      />
    </div>
  );
}
