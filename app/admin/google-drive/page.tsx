import Link from "next/link";
import { cookies } from "next/headers";
import { requireAdmin } from "@/lib/auth";
import {
  driveClient,
  driveConnected,
  driveStatus,
  explainDriveError,
  clientProblem,
} from "@/lib/photos/drive";
import CopyBox from "@/components/CopyBox";
import DriveTest from "@/components/DriveTest";

const PROBLEMS: Record<string, string> = {
  expired: "That took too long or was opened in another window. Please connect again.",
  declined:
    "Google didn't give permission. Please connect again, and allow access if Google asks with a tick box.",
  failed: "Google couldn't finish connecting. Check the client ID and secret in Vercel, then try again.",
};

const gb = (bytes: number) => `${(bytes / 1024 ** 3).toFixed(1)} GB`;

export default async function GoogleDrivePage({
  searchParams,
}: {
  searchParams: Promise<{ result?: string }>;
}) {
  await requireAdmin();
  const { result } = await searchParams;
  const fresh = result === "connected" ? (await cookies()).get("drive_token")?.value : undefined;
  // Once the value is saved and built in, there is nothing left to copy.
  const token = fresh === process.env.GOOGLE_DRIVE_REFRESH_TOKEN?.trim() ? undefined : fresh;
  const connected = driveConnected();

  let status: Awaited<ReturnType<typeof driveStatus>> | null = null;
  let problem = "";
  if (connected && !token) {
    try {
      status = await driveStatus();
    } catch (error) {
      console.error(error);
      problem = explainDriveError(error);
    }
  }

  return (
    <div className="mx-auto max-w-2xl px-4 py-10">
      <h1 className="text-2xl font-bold text-ranch-green">Photo originals in Google Drive</h1>
      <Link href="/admin" className="text-sm text-gray-500 underline">
        Back to Member Approvals
      </Link>

      <div className="mt-6 flex flex-col gap-4 rounded-2xl bg-white p-6 text-sm shadow">
        {result && PROBLEMS[result] && (
          <p role="alert" className="text-red-600">
            {PROBLEMS[result]}
          </p>
        )}

        {token ? (
          <>
            <p className="font-semibold text-ranch-green">
              Google said yes. One step is left: save this in Vercel.
            </p>
            <p>
              In Vercel, add a setting with this name and value, tick Production and Preview,
              then redeploy.
            </p>
            <CopyBox label="Name" value="GOOGLE_DRIVE_REFRESH_TOKEN" />
            <CopyBox label="Value" value={token} secret />
            <p className="text-gray-500">
              The value works like a password, so don&apos;t put it anywhere else. This page
              shows it for 10 minutes. If you miss it, connect again.
            </p>
          </>
        ) : !driveClient() ? (
          <p>Not set up yet. {clientProblem()}</p>
        ) : (
          <>
            {status ? (
              <>
                <p>
                  Connected to <strong>{status.account}</strong>, using {gb(status.used)}
                  {status.limit && ` of ${gb(status.limit)}`}.
                </p>
                <DriveTest />
              </>
            ) : (
              <p className={problem ? "text-red-600" : ""} role={problem ? "alert" : undefined}>
                {problem || "Ready to connect."}
              </p>
            )}
            {!status && (
              <p className="text-gray-500">
                Using the Google client that starts with {driveClient()?.id.slice(0, 12)}. Sign in
                as the account that made it, because Google refuses any other.
              </p>
            )}
            {/* A plain link, so the site never opens it ahead of time. */}
            <a
              href="/admin/google-drive/connect"
              className={
                status
                  ? "text-gray-500 underline"
                  : "self-start rounded-lg bg-ranch-green px-3 py-2 font-semibold text-white hover:bg-green-800"
              }
            >
              {connected ? "Connect again" : "Connect Google Drive"}
            </a>
          </>
        )}
      </div>
    </div>
  );
}
