import "server-only";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

// Full-size originals go to the Google Drive of the ranch's own Google account.
// That account gives the site permission once, for "drive.file" only: the site
// can reach the files it made itself and nothing else in that Drive. All three
// settings are secrets kept in Vercel, never in this public repository.
export const DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.file";
const API = "https://www.googleapis.com/drive/v3";
const FOLDER_TYPE = "application/vnd.google-apps.folder";

const ID_ENDING = ".apps.googleusercontent.com";

function clientSettings() {
  return {
    id: process.env.GOOGLE_DRIVE_CLIENT_ID?.trim() ?? "",
    secret: process.env.GOOGLE_DRIVE_CLIENT_SECRET?.trim() ?? "",
  };
}

// Null unless both settings look right. A secret saved as the ID would
// otherwise end up in the web address that opens Google.
export function driveClient() {
  const { id, secret } = clientSettings();
  return id.endsWith(ID_ENDING) && secret && !secret.endsWith(ID_ENDING) ? { id, secret } : null;
}

// What is wrong with the two settings, for admins. Never includes any part of
// their values.
export function clientProblem(): string | null {
  if (driveClient()) return null;
  const { id, secret } = clientSettings();
  const where = process.env.VERCEL_ENV === "preview" ? "Preview" : "Production";
  const commit = process.env.VERCEL_GIT_COMMIT_SHA?.slice(0, 7);
  const build = `This ${where} build${commit ? ` (${commit})` : ""}`;
  const missing = [
    !id && "GOOGLE_DRIVE_CLIENT_ID",
    !secret && "GOOGLE_DRIVE_CLIENT_SECRET",
  ].filter(Boolean);
  if (missing.length)
    return `${build} can't see ${missing.join(" or ")}. In Vercel, check that each name is exactly right and that ${where} is ticked, then redeploy.`;

  const wrongId = !id.endsWith(ID_ENDING);
  const wrongSecret = secret.endsWith(ID_ENDING);
  const problem =
    wrongId && wrongSecret
      ? "GOOGLE_DRIVE_CLIENT_ID and GOOGLE_DRIVE_CLIENT_SECRET look swapped."
      : wrongId
        ? "GOOGLE_DRIVE_CLIENT_ID doesn't hold a client ID."
        : "GOOGLE_DRIVE_CLIENT_SECRET holds a client ID instead of the secret.";
  return `${problem} The client ID ends in ${ID_ENDING}, and the secret is the other value Google shows. Correct this in Vercel, then redeploy. (${build})`;
}

export function driveConnected(): boolean {
  return Boolean(driveClient() && process.env.GOOGLE_DRIVE_REFRESH_TOKEN?.trim());
}

// A failed request to Google. Only the status and Google's short reason code
// are kept, because the full answer can hold file names.
export class DriveError extends Error {
  constructor(
    public step: "sign-in" | "request",
    public status: number,
    public reason: string
  ) {
    super(`Google Drive ${step} failed (${status}${reason ? `, ${reason}` : ""})`);
  }
}

async function driveError(step: "sign-in" | "request", response: Response) {
  const body = await response.json().catch(() => null);
  const reason = body?.error?.errors?.[0]?.reason ?? body?.error;
  return new DriveError(step, response.status, typeof reason === "string" ? reason : "");
}

// What an admin can do about it.
export function explainDriveError(error: unknown): string {
  if (!(error instanceof DriveError)) return "Google Drive couldn't be reached.";
  if (error.reason === "invalid_client")
    return `${error.message}. Google didn't accept the client ID and secret. Check both in Vercel.`;
  if (error.reason === "invalid_grant")
    return `${error.message}. The permission has ended or was removed. Connect again to renew it.`;
  if (error.reason === "accessNotConfigured")
    return `${error.message}. The Google Drive API isn't turned on in the Google project yet.`;
  if (error.reason === "storageQuotaExceeded")
    return `${error.message}. The ranch's Google Drive is full.`;
  return `${error.message}.`;
}

let cachedToken: { value: string; from: string; expires: number } | null = null;

async function accessToken(): Promise<string> {
  const client = driveClient();
  const refreshToken = process.env.GOOGLE_DRIVE_REFRESH_TOKEN?.trim();
  if (!client || !refreshToken) throw new Error("Google Drive is not set up");
  if (cachedToken?.from === refreshToken && cachedToken.expires > Date.now())
    return cachedToken.value;

  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    body: new URLSearchParams({
      client_id: client.id,
      client_secret: client.secret,
      refresh_token: refreshToken,
      grant_type: "refresh_token",
    }),
    cache: "no-store",
  });
  if (!response.ok) throw await driveError("sign-in", response);
  const token = await response.json();
  cachedToken = {
    value: token.access_token,
    from: refreshToken,
    expires: Date.now() + (token.expires_in - 60) * 1000,
  };
  return cachedToken.value;
}

// Trades the one-time code Google sends back for lasting permission.
export async function exchangeCode(code: string, redirectUri: string) {
  const client = driveClient();
  if (!client) throw new Error("Google Drive is not set up");
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    body: new URLSearchParams({
      client_id: client.id,
      client_secret: client.secret,
      code,
      redirect_uri: redirectUri,
      grant_type: "authorization_code",
    }),
    cache: "no-store",
  });
  if (!response.ok) throw await driveError("sign-in", response);
  const token = await response.json();
  const allowed = String(token.scope ?? "").split(" ").includes(DRIVE_SCOPE);
  return allowed ? (token.refresh_token as string | undefined) : undefined;
}

async function callDrive(url: string, init: RequestInit = {}): Promise<Response> {
  const response = await fetch(url, {
    ...init,
    headers: { ...init.headers, Authorization: `Bearer ${await accessToken()}` },
    cache: "no-store",
  });
  if (!response.ok) throw await driveError("request", response);
  return response;
}

const jsonPost = (body: object): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

// Whose Drive it is and how full it is, for the admin page.
export async function driveStatus() {
  const about = await (
    await callDrive(`${API}/about?fields=user(emailAddress),storageQuota(limit,usage)`)
  ).json();
  return {
    account: String(about.user?.emailAddress ?? ""),
    used: Number(about.storageQuota?.usage ?? 0),
    limit: about.storageQuota?.limit ? Number(about.storageQuota.limit) : null,
  };
}

// Saves a small file through the same steps as a photo, reads it back, and
// removes it.
export async function testDrive() {
  const content = Buffer.from(`Test from the ranch website, ${new Date().toISOString()}`);
  const session = await startUpload({
    name: "Website connection test.txt",
    type: "text/plain",
    size: content.length,
    folder: await rootFolder(),
    photoId: "connection-test",
  });
  const result = await sendChunk(session, content, 0, content.length);
  if (!result.done) throw new Error("The test file was not finished");
  const back = await (await callDrive(`${API}/files/${result.id}?alt=media`)).text();
  await callDrive(`${API}/files/${result.id}`, { method: "DELETE" });
  if (back !== content.toString()) throw new Error("The test file came back changed");
}

// The site labels what it makes with its own ids, so it can find a file again
// without trusting anything a browser sends.
async function find(key: string, value: string, extra = ""): Promise<string[]> {
  const query = new URLSearchParams({
    q: `appProperties has { key='${key}' and value='${value.replace(/[\\']/g, "\\$&")}' } and trashed = false${extra}`,
    fields: "files(id)",
    orderBy: "createdTime",
  });
  const { files } = await (await callDrive(`${API}/files?${query}`)).json();
  return (files ?? []).map((file: { id: string }) => file.id);
}

async function folder(key: string, value: string, name: string, parent?: string) {
  const [existing] = await find(key, value, ` and mimeType = '${FOLDER_TYPE}'`);
  if (existing) return existing;
  const made = await callDrive(
    `${API}/files?fields=id`,
    jsonPost({
      name,
      mimeType: FOLDER_TYPE,
      appProperties: { [key]: value },
      ...(parent && { parents: [parent] }),
    })
  );
  return (await made.json()).id as string;
}

const rootFolder = () => folder("ranchFolder", "photos", "Lone Rock Ranch photos");

export async function albumFolder(album: { id: string; title: string }) {
  return folder("albumId", album.id, album.title, await rootFolder());
}

type Upload = { name: string; type: string; size: number; folder: string; photoId: string };

// Opens an upload and returns the private address the pieces are sent to.
export async function startUpload(file: Upload): Promise<string> {
  const { headers, ...init } = jsonPost({
    name: file.name,
    parents: [file.folder],
    appProperties: { photoId: file.photoId },
  });
  const response = await callDrive(
    "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id",
    {
      ...init,
      headers: {
        ...headers,
        "X-Upload-Content-Type": file.type,
        "X-Upload-Content-Length": String(file.size),
      },
    }
  );
  const address = response.headers.get("location");
  if (!address) throw new Error("Google Drive did not open an upload");
  return address;
}

// Sends one piece. "next" is where Google wants the next piece to start. An
// empty piece asks how much has arrived, to pick up after a dropped connection.
export async function sendChunk(
  session: string,
  chunk: Buffer,
  start: number,
  size: number
): Promise<{ done: true; id: string } | { done: false; next: number }> {
  const response = await fetch(session, {
    method: "PUT",
    headers: {
      "Content-Range": chunk.length
        ? `bytes ${start}-${start + chunk.length - 1}/${size}`
        : `bytes */${size}`,
    },
    body: new Uint8Array(chunk),
    redirect: "manual", // 308 means "send more", not "go elsewhere"
    cache: "no-store",
  });
  if (response.status === 308) {
    const last = response.headers.get("range")?.match(/-(\d+)$/)?.[1];
    return { done: false, next: last ? Number(last) + 1 : 0 };
  }
  if (!response.ok) throw await driveError("request", response);
  return { done: true, id: (await response.json()).id };
}

// Moves a deleted photo's original, or a deleted album's folder, to the Drive's
// trash, where Google keeps it for 30 days.
export async function trashInDrive(key: "photoId" | "albumId", value: string) {
  for (const id of await find(key, value)) {
    await callDrive(`${API}/files/${id}`, {
      ...jsonPost({ trashed: true }),
      method: "PATCH",
    });
  }
}

// The browser holds the upload's details between pieces, sealed so that it can
// neither read nor change them.
function sealingKey() {
  const client = driveClient();
  if (!client) throw new Error("Google Drive is not set up");
  return createHash("sha256").update(`photo-upload:${client.secret}`).digest();
}

export type Ticket = { session: string; photoId: string; userId: string; size: number };

export function sealTicket(ticket: Ticket): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", sealingKey(), iv);
  const sealed = Buffer.concat([cipher.update(JSON.stringify(ticket), "utf8"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), sealed]).toString("base64url");
}

export function openTicket(value: string): Ticket | null {
  try {
    const data = Buffer.from(value, "base64url");
    const decipher = createDecipheriv("aes-256-gcm", sealingKey(), data.subarray(0, 12), {
      authTagLength: 16,
    });
    decipher.setAuthTag(data.subarray(12, 28));
    const opened = Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]);
    return JSON.parse(opened.toString("utf8"));
  } catch {
    return null;
  }
}
