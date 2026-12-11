import { handleRequest, type AppConfig } from "./app.ts";
import { D1ReportStore } from "./store.ts";
import type { WorkerEnv } from "./types.ts";
import { DEFAULT_RELEASE_REPO, getCachedLatestRelease } from "./version.ts";

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

function buildConfig(env: WorkerEnv): AppConfig {
  return {
    rateLimitSalt: env.RATE_LIMIT_SALT?.trim() || "default-dev-salt",
    maxReportsPerHourPerIp: parsePositiveInt(env.MAX_REPORTS_PER_HOUR_PER_IP, 10),
    maxReportsPerDayPerIp: parsePositiveInt(env.MAX_REPORTS_PER_DAY_PER_IP, 30),
    minAppVersion: env.MIN_APP_VERSION?.trim() || undefined,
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
    const repo = env.RELEASE_REPO?.trim() || DEFAULT_RELEASE_REPO;
    const minFallback = env.MIN_APP_VERSION?.trim() || undefined;
    return handleRequest(request, {
      store,
      config: buildConfig(env),
      getLatestRelease: () =>
        getCachedLatestRelease(repo, { minVersionFallback: minFallback }),
    });
  },
};
