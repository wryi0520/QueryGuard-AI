import 'dotenv/config';
import express from 'express';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { GoogleGenAI } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.use(express.json({ limit: '64kb' }));

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY' || !apiKey.trim()) {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

app.get('/api/health', (_req, res) => {
  const hasGeminiKey = Boolean(
    process.env.GEMINI_API_KEY &&
      process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY' &&
      process.env.GEMINI_API_KEY.trim().length > 0
  );
  res.json({ ok: true, liveAiAvailable: hasGeminiKey });
});

app.post('/api/analyze', async (req, res) => {
  const { code, stageId, staticFindings } = req.body ?? {};

  if (typeof code !== 'string' || !code.trim()) {
    res.status(400).json({ error: '분석할 코드가 비어 있습니다.' });
    return;
  }
  if (code.length > 15000) {
    res.status(400).json({ error: '코드 길이는 최대 15,000자까지 분석할 수 있습니다.' });
    return;
  }

  const ai = getGeminiClient();
  if (!ai) {
    res.status(503).json({
      error:
        '서버에 GEMINI_API_KEY 환경 변수가 설정되어 있지 않습니다. Settings > Secrets에서 키를 등록하거나 데모 모드를 사용해 시연을 계속하세요.',
    });
    return;
  }

  const findingsText = Array.isArray(staticFindings)
    ? staticFindings
        .slice(0, 12)
        .map(
          (f: { ruleId?: string; severity?: string; line?: number; title?: string }) =>
            `- [${f.ruleId ?? 'QG'}] ${f.severity ?? ''} (${f.line ?? '?'}행): ${f.title ?? ''}`
        )
        .join('\n')
    : '없음';

  const prompt = [
    `당신은 광운인공지능고등학교 코딩파티 발표용 SQL 인젝션 보안 진단 엔진 'QueryGuard AI'입니다.`,
    `현재 스테이지: ${String(stageId ?? 'stage3')}`,
    `1차 정적 정규식 검사 결과:\n${findingsText}`,
    `분석할 소스 코드:\n\`\`\`\n${code}\n\`\`\``,
    `요구사항:`,
    `1. SQL 인젝션 위험도를 SAFE, WARNING, CRITICAL 중 하나로 정확히 판정하세요.`,
    `2. Prepared Statement(?, $1, %s tuple 바인딩 등)가 안전하게 적용되었으면 isPreparedStatement를 true, 위험도를 SAFE, 점수를 90~100으로 평가하세요.`,
    `3. 모든 설명은 고등학생 심사위원과 관객이 직관적으로 이해할 수 있는 자연스러운 한국어로 작성하세요.`,
    `4. attackPayload에는 실제 교육용 SQL 인젝션 테스트 페이로드 예시를 제시하세요.`,
    `5. fixedCode에는 바로 복사·적용할 수 있는 안전한 Prepared Statement 수정 코드를 작성하세요.`,
  ].join('\n\n');

  try {
    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      input: prompt,
      system_instruction:
        'You are a strict, accurate SQL injection security auditor. Output strictly valid JSON matching the requested schema in Korean.',
      store: false,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            riskLevel: {
              type: 'string',
              enum: ['SAFE', 'WARNING', 'CRITICAL'],
              description: 'Risk classification',
            },
            score: {
              type: 'integer',
              description: 'Security score from 0 to 100',
            },
            title: { type: 'string', description: 'Short headline in Korean' },
            summary: { type: 'string', description: '1-2 sentence executive summary in Korean' },
            vulnerabilities: {
              type: 'array',
              items: { type: 'string' },
              description: 'List of detected vulnerabilities in Korean',
            },
            attackPayload: {
              type: 'string',
              description: 'Example SQL injection payload for educational demo',
            },
            attackEffect: {
              type: 'string',
              description: 'What happens if the payload runs against this code',
            },
            fixedCode: {
              type: 'string',
              description: 'Complete safe Prepared Statement replacement code',
            },
            explanation: {
              type: 'string',
              description: 'Why Prepared Statement prevents the attack',
            },
            defenseChecklist: {
              type: 'array',
              items: { type: 'string' },
              description: '3 concise actionable defense recommendations in Korean',
            },
            isPreparedStatement: {
              type: 'boolean',
              description: 'Whether the input code safely uses parameterized queries',
            },
          },
          required: [
            'riskLevel',
            'score',
            'title',
            'summary',
            'vulnerabilities',
            'attackPayload',
            'attackEffect',
            'fixedCode',
            'explanation',
            'defenseChecklist',
            'isPreparedStatement',
          ],
        },
      },
    });

    const rawText = interaction.output_text?.trim();
    if (!rawText) {
      res.status(502).json({ error: 'Gemini 모델이 빈 응답을 반환했습니다.' });
      return;
    }

    const parsed = JSON.parse(rawText);
    const riskLevel =
      parsed.riskLevel === 'SAFE' || parsed.riskLevel === 'WARNING' || parsed.riskLevel === 'CRITICAL'
        ? parsed.riskLevel
        : 'WARNING';
    const score = Math.max(0, Math.min(100, Number(parsed.score) || 50));

    res.json({
      riskLevel,
      score,
      title: String(parsed.title || '보안 진단 완료'),
      summary: String(parsed.summary || ''),
      vulnerabilities: Array.isArray(parsed.vulnerabilities) ? parsed.vulnerabilities.map(String) : [],
      attackPayload: String(parsed.attackPayload || ''),
      attackEffect: String(parsed.attackEffect || ''),
      vulnerableCode: code.trim(),
      fixedCode: String(parsed.fixedCode || code.trim()),
      explanation: String(parsed.explanation || ''),
      defenseChecklist: Array.isArray(parsed.defenseChecklist)
        ? parsed.defenseChecklist.map(String).slice(0, 5)
        : [],
      isPreparedStatement: Boolean(parsed.isPreparedStatement),
      source: 'gemini',
      modelName: 'gemini-helium',
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : '알 수 없는 서버 오류';
    console.error('[/api/analyze] Gemini API error:', message);
    res.status(502).json({
      error: `Gemini API 호출에 실패했습니다: ${message}`,
    });
  }
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`QueryGuard AI server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
