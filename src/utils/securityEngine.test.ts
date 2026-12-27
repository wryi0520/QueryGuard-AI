import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeStaticCode,
  computeNextHp,
  evaluateDemoAnalysis,
} from './securityEngine';
import { STAGES } from '../data/stages';

test('Stage 1 vulnerable login code triggers CRITICAL static scan and demo report', () => {
  const stage1 = STAGES[0];
  const staticResult = analyzeStaticCode(stage1.initialCode);
  assert.equal(staticResult.staticRisk, 'CRITICAL');
  assert.ok(staticResult.findings.some((f) => f.ruleId === 'QG-101'));
  assert.ok(staticResult.staticScore < 40);

  const report = evaluateDemoAnalysis(stage1.initialCode, 'stage1', staticResult);
  assert.equal(report.riskLevel, 'CRITICAL');
  assert.ok(report.attackPayload.includes('OR'));
  assert.equal(report.isPreparedStatement, false);
});

test('Stage 1 reference Prepared Statement patch passes as SAFE', () => {
  const stage1 = STAGES[0];
  const staticResult = analyzeStaticCode(stage1.referenceFix);
  assert.equal(staticResult.staticRisk, 'SAFE');
  assert.equal(staticResult.hasParameterizedQuery, true);

  const report = evaluateDemoAnalysis(stage1.referenceFix, 'stage1', staticResult);
  assert.equal(report.riskLevel, 'SAFE');
  assert.equal(report.isPreparedStatement, true);
  assert.ok(report.score >= 95);
});

test('Stage 2 template literal LIKE query triggers CRITICAL and fixed version passes', () => {
  const stage2 = STAGES[1];
  const vulnScan = analyzeStaticCode(stage2.initialCode);
  assert.equal(vulnScan.staticRisk, 'CRITICAL');
  assert.ok(vulnScan.findings.some((f) => f.ruleId === 'QG-103'));

  const vulnReport = evaluateDemoAnalysis(stage2.initialCode, 'stage2', vulnScan);
  assert.equal(vulnReport.riskLevel, 'CRITICAL');
  assert.ok(vulnReport.attackPayload.includes('UNION SELECT'));

  const safeScan = analyzeStaticCode(stage2.referenceFix);
  assert.equal(safeScan.staticRisk, 'SAFE');
  assert.equal(safeScan.hasParameterizedQuery, true);
});

test('Stage 3 detects Python f-string, PHP concat, Java PreparedStatement, and dynamic ORDER BY', () => {
  const pyVuln = `def find(cursor, name):
    q = f"SELECT * FROM users WHERE name = '{name}'"
    cursor.execute(q)`;
  assert.equal(analyzeStaticCode(pyVuln).staticRisk, 'CRITICAL');
  assert.ok(analyzeStaticCode(pyVuln).findings.some((f) => f.ruleId === 'QG-104'));

  const phpVuln = `$sql = "DELETE FROM posts WHERE id = " . $_GET['id'];`;
  assert.equal(analyzeStaticCode(phpVuln).staticRisk, 'CRITICAL');
  assert.ok(analyzeStaticCode(phpVuln).findings.some((f) => f.ruleId === 'QG-102'));

  const javaSafe = `PreparedStatement pstmt = conn.prepareStatement("SELECT id FROM users WHERE email = ?");
pstmt.setString(1, email);`;
  const javaScan = analyzeStaticCode(javaSafe);
  assert.equal(javaScan.staticRisk, 'SAFE');
  assert.equal(javaScan.hasParameterizedQuery, true);

  const orderByWarn = `const sql = "SELECT id FROM orders ORDER BY " + sortCol;`;
  const orderScan = analyzeStaticCode(orderByWarn);
  assert.ok(orderScan.findings.some((f) => f.ruleId === 'QG-201'));
});

test('Empty code input returns WARNING without crashing', () => {
  const emptyScan = analyzeStaticCode('   \n  ');
  assert.equal(emptyScan.scannedLines, 0);
  assert.equal(emptyScan.findings[0].ruleId, 'QG-000');
});

test('HP transitions drop on CRITICAL/WARNING and recover to 100 with defenseSuccess on SAFE', () => {
  const hit1 = computeNextHp(100, 'CRITICAL', false);
  assert.equal(hit1.nextHp, 52);
  assert.equal(hit1.defenseSuccess, false);
  assert.equal(hit1.stageCleared, false);

  const warn = computeNextHp(80, 'WARNING', false);
  assert.equal(warn.nextHp, 60);
  assert.equal(warn.defenseSuccess, false);

  const win = computeNextHp(52, 'SAFE', true);
  assert.equal(win.nextHp, 100);
  assert.equal(win.delta, 48);
  assert.equal(win.defenseSuccess, true);
  assert.equal(win.stageCleared, true);
});
