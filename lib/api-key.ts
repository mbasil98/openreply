import { createHash, timingSafeEqual } from "node:crypto";
import { getCurrentUserId, getCurrentWorkspaceId } from "@/lib/auth";
import { prisma } from "@/lib/db/client";
import {
  getCurrentWorkspaceContext,
  type WorkspaceContext,
} from "@/lib/workspace-access";

/**
 * API key access for scripts and the local MCP server (see mcp/README.md).
 *
 * Two environment variables switch it on; with either missing, no key works:
 * - OPENREPLY_API_KEY: the key itself, at least 32 characters.
 * - OPENREPLY_API_KEY_EMAIL: the sign-in email of the user the key acts as.
 *
 * A request that carries a Bearer header is judged on that key alone and never
 * falls back to a browser session. Requests without one take the same session
 * path as before.
 */
const MIN_KEY_LENGTH = 32;

function readBearer(request: Request): string | null {
  const header = request.headers.get("authorization")?.trim();
  if (!header || !/^bearer(\s|$)/i.test(header)) return null;
  return header.slice("bearer".length).trim();
}

function isValidKey(candidate: string): boolean {
  const expected = process.env.OPENREPLY_API_KEY?.trim() ?? "";
  if (expected.length < MIN_KEY_LENGTH) return false;
  // Hashing first gives both sides the same length, which timingSafeEqual
  // requires, without revealing the length of the real key.
  const digest = (value: string) => createHash("sha256").update(value).digest();
  return timingSafeEqual(digest(candidate), digest(expected));
}

async function getApiKeyContext(
  candidate: string
): Promise<WorkspaceContext | null> {
  if (!isValidKey(candidate)) return null;

  const email = process.env.OPENREPLY_API_KEY_EMAIL?.trim().toLowerCase();
  if (!email) return null;

  // Same "first workspace joined" rule the browser session uses.
  const membership = await prisma.workspaceMember.findFirst({
    where: { user: { email } },
    include: { workspace: true },
    orderBy: { createdAt: "asc" },
  });
  if (!membership) return null;

  return {
    userId: membership.userId,
    workspaceId: membership.workspaceId,
    workspace: membership.workspace,
    role: membership.role,
  };
}

export async function getRequestWorkspaceContext(
  request: Request
): Promise<WorkspaceContext | null> {
  const bearer = readBearer(request);
  return bearer === null
    ? getCurrentWorkspaceContext()
    : getApiKeyContext(bearer);
}

export async function getRequestWorkspaceId(
  request: Request
): Promise<string | null> {
  const bearer = readBearer(request);
  if (bearer === null) return getCurrentWorkspaceId();
  return (await getApiKeyContext(bearer))?.workspaceId ?? null;
}

export async function getRequestUserId(
  request: Request
): Promise<string | null> {
  const bearer = readBearer(request);
  if (bearer === null) return getCurrentUserId();
  return (await getApiKeyContext(bearer))?.userId ?? null;
}
