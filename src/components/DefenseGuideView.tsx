import { useState } from 'react';
import { ShieldAlert, ShieldCheck } from 'lucide-react';

export function DefenseGuideView() {
  const [userInput, setUserInput] = useState(`' OR '1'='1' -- `);

  const vulnerableSql = `SELECT id, username, role FROM users\nWHERE username = '${userInput}' AND password = '...'`;
  const safeSql = `PREPARE stmt FROM 'SELECT id, username, role FROM users WHERE username = ? AND password = ?';\nEXECUTE stmt USING @input;\n-- @input = ${JSON.stringify(userInput)} (단순 문자열 데이터로만 바인딩됨)`;

  const isInjectionInput = /('|--|;|\/\*|\bOR\b|\bUNION\b|\bDROP\b)/i.test(userInput);

  return (
    <div className="mx-auto max-w-[1100px] py-8 sm:py-12">
      <div className="max-w-2xl">
        <p className="text-xs font-medium text-zinc-400">
          핵심 원리 · 발표 시연용 인터랙티브 해설
        </p>
        <h1
          className="mt-2 text-3xl font-bold tracking-[-0.03em] text-white sm:text-4xl"
          style={{ textWrap: 'balance' }}
        >
          코드와 데이터를 분리하는 순간, SQL 인젝션은 끝납니다.
        </h1>
        <p className="mt-3 text-sm leading-relaxed text-zinc-400 sm:text-base">
          아래 입력창에 공격 페이로드를 직접 타이핑해 보세요. 문자열 결합 방식과 Prepared Statement가 동일한 입력을 어떻게 다르게 해석하는지 즉시 확인할 수 있습니다.
        </p>
      </div>

      {/* Live Payload Playground */}
      <div className="mt-8 rounded-xl border border-white/[0.08] bg-[#0F1115] p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div className="flex-1">
            <label
              htmlFor="payload-sim-input"
              className="block text-xs font-medium text-zinc-300"
            >
              공격자 입력값 (username 파라미터)
            </label>
            <input
              id="payload-sim-input"
              type="text"
              value={userInput}
              onChange={(e) => setUserInput(e.target.value)}
              className="mt-2 w-full rounded-lg border border-white/[0.12] bg-[#07080A] px-3.5 py-2.5 font-mono text-sm text-amber-300 focus:border-blue-400 focus:outline-none"
            />
          </div>
          <div className="flex flex-wrap gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setUserInput(`' OR '1'='1' -- `)}
              className="rounded-lg border border-white/[0.1] bg-[#07080A] px-3 py-2 text-xs text-zinc-300 hover:bg-white/[0.06] whitespace-nowrap"
            >
              인증 우회
            </button>
            <button
              type="button"
              onClick={() => setUserInput(`%' UNION SELECT id, pw FROM users --`)}
              className="rounded-lg border border-white/[0.1] bg-[#07080A] px-3 py-2 text-xs text-zinc-300 hover:bg-white/[0.06] whitespace-nowrap"
            >
              UNION 유출
            </button>
            <button
              type="button"
              onClick={() => setUserInput('kwangwoon_student')}
              className="rounded-lg border border-white/[0.1] bg-[#07080A] px-3 py-2 text-xs text-zinc-300 hover:bg-white/[0.06] whitespace-nowrap"
            >
              정상 입력
            </button>
          </div>
        </div>

        <div className="mt-6 grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="rounded-lg border border-red-500/25 bg-[#07080A] p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-red-400">
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              문자열 결합 방식 (취약)
            </div>
            <pre className="qg-scroll mt-3 overflow-x-auto font-mono text-xs leading-[1.7] text-zinc-200">
              <code>{vulnerableSql}</code>
            </pre>
            <p className="mt-3 text-xs text-red-300/90">
              {isInjectionInput
                ? '특수문자가 SQL 문법(OR / --)으로 실행되어 쿼리 구조가 변조되었습니다.'
                : '정상 입력처럼 보이지만, 작은따옴표 한 글자만으로 언제든 침해됩니다.'}
            </p>
          </div>

          <div className="rounded-lg border border-emerald-500/25 bg-[#07080A] p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              Prepared Statement (안전)
            </div>
            <pre className="qg-scroll mt-3 overflow-x-auto font-mono text-xs leading-[1.7] text-zinc-200">
              <code>{safeSql}</code>
            </pre>
            <p className="mt-3 text-xs text-emerald-300/90">
              DB 엔진이 쿼리 구조를 먼저 고정하므로 입력값 안의 어떤 명령어도 실행되지 않습니다.
            </p>
          </div>
        </div>
      </div>

      {/* 3-Step Architecture Summary */}
      <div className="mt-8 grid grid-cols-1 gap-4 md:grid-cols-3">
        {[
          {
            num: '01',
            title: '1차 정적 정규식 검사',
            body: '문자열 결합(+), 템플릿 리터럴(${}), Python f-string 등 위험 패턴을 브라우저에서 즉시 탐지해 로그로 표시합니다.',
          },
          {
            num: '02',
            title: '2차 AI 심층 진단',
            body: '문맥을 이해하는 Gemini 분석(또는 안정 시연용 데모 JSON)이 예상 공격 페이로드와 안전 패치 코드를 생성합니다.',
          },
          {
            num: '03',
            title: '방어 검증 루프',
            body: '추천 패치를 적용해 재진단하면 위험도가 SAFE로 전환되고 시스템 HP가 100으로 회복되는 즉각적 피드백을 제공합니다.',
          },
        ].map((step) => (
          <div
            key={step.num}
            className="rounded-xl border border-white/[0.08] bg-[#0F1115] p-5"
          >
            <span className="font-mono text-xs font-semibold text-zinc-500 tabular-nums">
              {step.num}
            </span>
            <h2 className="mt-2 text-base font-semibold text-white">{step.title}</h2>
            <p className="mt-2 text-xs leading-relaxed text-zinc-400">{step.body}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
