import type { Metadata } from "next";
import { redirect } from "next/navigation";
import PhotoBackground from "@/components/PhotoBackground";
import ConfirmButton from "@/components/ConfirmButton";
import { confirmLink } from "./actions";

// Keeps the one-time code in this page's address from being sent to other sites.
export const metadata: Metadata = { referrer: "same-origin" };

type Props = {
  searchParams: Promise<{ [key: string]: string | string[] | undefined }>;
};

// The links in our emails open this page. The code is only used when the member
// clicks the button, because some email services open every link to scan it,
// which would use up a one-time code before the member gets to it.
export default async function ConfirmPage({ searchParams }: Props) {
  const { token_hash: tokenHash, type } = await searchParams;

  if (typeof tokenHash !== "string" || !tokenHash) redirect("/login");

  const isReset = type === "recovery";

  return (
    <div className="flex min-h-screen items-center justify-center px-4 py-8">
      <PhotoBackground />
      <div className="w-full max-w-sm rounded-2xl bg-white p-8 text-center shadow-lg">
        <h1 className="text-2xl font-bold text-ranch-green">
          {isReset ? "Reset your password" : "Confirm your email"}
        </h1>
        <p className="mb-6 mt-3 text-sm text-gray-600">
          {isReset
            ? "Click below to choose a new password."
            : "Click below to confirm your email address for Lone Rock Ranch."}
        </p>
        <form action={confirmLink}>
          <input type="hidden" name="token_hash" value={tokenHash} />
          <input type="hidden" name="type" value={isReset ? "recovery" : "email"} />
          <ConfirmButton label={isReset ? "Continue" : "Confirm my email"} />
        </form>
      </div>
    </div>
  );
}
