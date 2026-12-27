# QueryGuard AI

광운인공지능고등학교 인공지능소프트웨어과 코딩파티 제출용 **하이브리드 SQL 인젝션 보안 진단 & 게임형 방어 시뮬레이터** 웹 애플리케이션입니다.

고대비 다크 UI와 삼색 신호등(`SAFE` · `WARNING` · `CRITICAL`)으로 취약점 위험도를 직관적으로 시각화하며, 발표 시연 중 네트워크나 API 한도 문제가 발생해도 멈추지 않도록 **데모 모드**를 기본 활성화해 두었습니다.

## 주요 기능

1. **하이브리드 분석 엔진**
   - **1차 정적 검사**: 브라우저에서 JavaScript 정규식으로 문자열 결합(`+`, `.`), 템플릿 리터럴(`${}`), Python f-string/`.format()`/`%`, 동적 `ORDER BY` 패턴을 즉시 탐지해 로그로 표시합니다.
   - **2차 AI 분석**: 데모 모드에서는 정교한 샘플 JSON 결과를 즉시 반환하며, Live AI 모드 전환 시 Express 서버의 `/api/analyze` 프록시가 서버 측 Gemini API(`gemini-helium`)로 심층 진단을 요청합니다.
2. **게임형 방어 시뮬레이터**
   - `Stage 1: 로그인 우회 방어` — 문자열 결합 로그인 쿼리를 Prepared Statement로 수정
   - `Stage 2: 검색창 조회 방어` — 템플릿 리터럴 `LIKE` 검색 쿼리의 `UNION SELECT` 유출 차단
   - `Stage 3: 자유 코드 진단` — JavaScript · Python · Java · PHP 등 자유 코드 진단 및 빠른 예제 프리셋
   - 안전한 Prepared Statement로 수정해 재진단하면 HP가 `100 / 100`으로 회복되며 **방어 성공** 연출이 표시됩니다.
3. **보안 및 시연 안정성**
   - 소스 코드나 브라우저 `localStorage`에 API 키를 저장하지 않고, 서버 환경 변수(`GEMINI_API_KEY`)와 `/api/analyze` 프록시를 통해 연동합니다.
   - 진단 기록과 스테이지 완료 상태는 `localStorage`에 자동 저장되며, 상단 **방어 원리** 탭에서 인터랙티브 페이로드 비교 시연을 지원합니다.

## 기술 스택

- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS v4, Lucide Icons
- **Backend**: Node.js, Express, `@google/genai` (Interactions API)
- **Test**: Node.js built-in test runner (`node:test`) via `tsx`

## 로컬 실행 방법

```bash
# 1. 의존성 설치
npm install

# 2. (선택) Live Gemini API를 사용할 경우 환경 변수 설정
cp .env.example .env
# .env 파일에 GEMINI_API_KEY="YOUR_KEY" 입력
# 입력하지 않아도 데모 모드로 모든 기능을 즉시 시연할 수 있습니다.

# 3. 개발 서버 실행 (http://localhost:3000)
npm run dev
```

## 빌드 및 테스트

```bash
# 정적 검사 엔진 및 HP 로직 단위 테스트
npx tsx --test src/utils/securityEngine.test.ts

# TypeScript 타입 검사
npm run lint

# 프로덕션 빌드
npm run build
```

## 프로젝트 구조

```text
├── server.ts                  # Express 서버 및 /api/analyze Gemini 프록시
├── index.html                 # 진입 HTML 및 폰트·메타 설정
├── .env.example               # 환경 변수 예시 (실제 키 미포함)
└── src/
    ├── App.tsx                # 메인 워크벤치, 스테이지·HP·히스토리 상태 관리
    ├── index.css              # Tailwind v4 설정 및 애니메이션 스타일
    ├── types/security.ts      # 공통 TypeScript 타입 정의
    ├── data/stages.ts         # Stage 1~3 문제 코드, 정답 패치, 프리셋
    ├── utils/
    │   ├── securityEngine.ts      # 1차 정규식 정적 검사, 데모 분석, HP 계산
    │   ├── securityEngine.test.ts # 단위 테스트
    │   └── sound.ts               # Web Audio 기반 결과 효과음
    └── components/
        ├── Header.tsx             # 상단 내비게이션 바
        ├── CodeWorkbench.tsx      # 스테이지 탭, 코드 에디터, 실행 버튼
        ├── StaticLogPanel.tsx     # 1차 정적 검사 로그 카드
        ├── TrafficLightPanel.tsx  # 삼색 신호등, 보안 점수, HP 게이지
        ├── ComparisonCard.tsx     # 예상 공격 페이로드 및 수정 전후 코드 비교
        ├── DefenseGuideView.tsx   # 방어 원리 인터랙티브 시연 뷰
        ├── HistoryView.tsx        # 진단 기록 테이블 및 필터
        └── SettingsDialog.tsx     # 데모/Live 모드, 효과음, 초기화 설정 창
```
