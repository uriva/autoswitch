import type { LatestReleaseInfo } from "./types.ts";

export const DEFAULT_RELEASE_REPO = "uriva/retype";
export const DEFAULT_DOWNLOAD_URL = "https://retype.uriv.me";
export const DEFAULT_RELEASE_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const GITHUB_FETCH_TIMEOUT_MS = 3000;

const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:[-+._].*)?$/i;

export type SemverTuple = readonly [number, number, number];

export function parseSemver(raw: string): SemverTuple | null {
  const match = SEMVER_RE.exec(raw.trim());
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch)
  ) {
    return null;
  }
  return [major, minor, patch];
}

export function normalizeVersionString(raw: string): string {
  const parsed = parseSemver(raw);
  if (!parsed) return raw.trim().replace(/^v/i, "");
  return `${parsed[0]}.${parsed[1]}.${parsed[2]}`;
}

export function compareSemver(a: SemverTuple, b: SemverTuple): -1 | 0 | 1 {
  const [aMaj, aMin, aPat] = a;
  const [bMaj, bMin, bPat] = b;
  if (aMaj !== bMaj) return aMaj < bMaj ? -1 : 1;
  if (aMin !== bMin) return aMin < bMin ? -1 : 1;
  if (aPat !== bPat) return aPat < bPat ? -1 : 1;
  return 0;
}

/**
 * Returns true strictly when both versions parse as semver and clientVersion < latestVersion.
 * Unparseable/custom dev versions fail open so legitimate reports are never silently dropped.
 */
export function isVersionOutdated(clientVersion: string, latestVersion: string): boolean {
  const client = parseSemver(clientVersion);
  const latest = parseSemver(latestVersion);
  if (!client || !latest) return false;
  return compareSemver(client, latest) < 0;
}

export function buildReleaseInfo(
  version: string,
  releaseUrl?: string,
  downloadUrl = DEFAULT_DOWNLOAD_URL,
): LatestReleaseInfo {
  const normalized = normalizeVersionString(version);
  return {
    version: normalized,
    download_url: downloadUrl,
    release_url: releaseUrl || `https://github.com/${DEFAULT_RELEASE_REPO}/releases/latest`,
  };
}

interface CacheEntry {
  info: LatestReleaseInfo;
  fetchedAtMs: number;
}

const releaseCache = new Map<string, CacheEntry>();

export function clearReleaseCache(): void {
  releaseCache.clear();
}

export interface FetchLatestReleaseOptions {
  ttlMs?: number;
  nowMs?: number;
  fetchImpl?: typeof fetch;
  minVersionFallback?: string;
}

export async function getCachedLatestRelease(
  repo: string,
  options: FetchLatestReleaseOptions = {},
): Promise<LatestReleaseInfo | null> {
  const cleanRepo = repo.trim() || DEFAULT_RELEASE_REPO;
  const ttlMs = options.ttlMs ?? DEFAULT_RELEASE_CACHE_TTL_MS;
  const nowMs = options.nowMs ?? Date.now();
  const cached = releaseCache.get(cleanRepo);

  if (cached && nowMs - cached.fetchedAtMs < ttlMs) {
    return cached.info;
  }

  const fetchFn = options.fetchImpl ?? fetch;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), GITHUB_FETCH_TIMEOUT_MS);
    let response: Response;
    try {
      const init: RequestInit & { cf?: Record<string, unknown> } = {
        method: "GET",
        headers: {
          Accept: "application/vnd.github+json",
          "User-Agent": "retype-report-intake",
        },
        signal: controller.signal,
        cf: { cacheTtl: Math.max(60, Math.floor(ttlMs / 1000)), cacheEverything: true },
      };
      response = await fetchFn(
        `https://api.github.com/repos/${cleanRepo}/releases/latest`,
        init,
      );
    } finally {
      clearTimeout(timer);
    }

    if (response.ok) {
      const data = (await response.json()) as {
        tag_name?: unknown;
        html_url?: unknown;
      };
      if (typeof data.tag_name === "string" && parseSemver(data.tag_name)) {
        const info = buildReleaseInfo(
          data.tag_name,
          typeof data.html_url === "string" && data.html_url.trim()
            ? data.html_url.trim()
            : `https://github.com/${cleanRepo}/releases/latest`,
        );
        releaseCache.set(cleanRepo, { info, fetchedAtMs: nowMs });
        return info;
      }
    }
  } catch {
    // Fail open on GitHub network errors or timeouts; serve stale cache if available.
  }

  if (cached) {
    return cached.info;
  }
  if (options.minVersionFallback && parseSemver(options.minVersionFallback)) {
    return buildReleaseInfo(
      options.minVersionFallback,
      `https://github.com/${cleanRepo}/releases/latest`,
    );
  }
  return null;
}
