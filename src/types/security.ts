export type RiskLevel = 'SAFE' | 'WARNING' | 'CRITICAL';

export type StageId = 'stage1' | 'stage2' | 'stage3';

export type StaticSeverity = 'HIGH' | 'MEDIUM' | 'LOW' | 'PASS';

export type AnalysisMode = 'demo' | 'live';

export interface StaticFinding {
  id: string;
  ruleId: string;
  severity: StaticSeverity;
  line: number;
  title: string;
  snippet: string;
  detail: string;
  timestamp: string;
}

export interface StaticScanResult {
  findings: StaticFinding[];
  staticRisk: RiskLevel;
  staticScore: number;
  hasParameterizedQuery: boolean;
  scannedLines: number;
  elapsedMs: number;
}

export interface AnalysisReport {
  riskLevel: RiskLevel;
  score: number;
  title: string;
  summary: string;
  vulnerabilities: string[];
  attackPayload: string;
  attackEffect: string;
  vulnerableCode: string;
  fixedCode: string;
  explanation: string;
  defenseChecklist: string[];
  isPreparedStatement: boolean;
  source: 'demo' | 'gemini';
  modelName?: string;
}

export interface StageDefinition {
  id: StageId;
  shortLabel: string;
  title: string;
  objective: string;
  language: string;
  hint: string;
  initialCode: string;
  referenceFix: string;
  exampleAttackInput: string;
  exampleAttackPreview: string;
  safeQueryPreview: string;
}

export interface ScanHistoryItem {
  id: string;
  stageId: StageId;
  stageLabel: string;
  code: string;
  riskLevel: RiskLevel;
  score: number;
  title: string;
  source: 'demo' | 'gemini';
  createdAt: string;
}

export interface HpTransition {
  nextHp: number;
  delta: number;
  defenseSuccess: boolean;
  stageCleared: boolean;
}
