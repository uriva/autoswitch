import { handleRequest, type AppConfig } from "./app.ts";
import { D1ReportStore } from "./store.ts";
import type { WorkerEnv } from "./types.ts";

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

function buildConfig(env: WorkerEnv): AppConfig {
  return {
    githubRepo: env.GITHUB_REPO?.trim() || "uriva/retype",
    githubToken: env.GITHUB_TOKEN?.trim() || undefined,
    githubIssueLabel: env.GITHUB_ISSUE_LABEL?.trim() || "user-report",
    rateLimitSalt: env.RATE_LIMIT_SALT?.trim() || "default-dev-salt",
    maxReportsPerHourPerIp: parsePositiveInt(env.MAX_REPORTS_PER_HOUR_PER_IP, 10),
    maxReportsPerDayPerIp: parsePositiveInt(env.MAX_REPORTS_PER_DAY_PER_IP, 30),
    maxDailyGithubIssues: parsePositiveInt(env.MAX_DAILY_GITHUB_ISSUES, 25),
    chaff: {
      geminiApiKey: env.GEMINI_API_KEY?.trim() || undefined,
      jevApiKey: env.JEV_API_KEY?.trim() || undefined,
      respanApiKey: env.RESPAN_API_KEY?.trim() || undefined,
      provider: env.DECISION_PROVIDER,
    },
  };
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const store = new D1ReportStore(env.REPORTS_DB);
    return handleRequest(request, {
      store,
      config: buildConfig(env),
    });
  },
};
