"use client";

import { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import Link from "next/link";
import { createClient } from "@/lib/supabase/client";
import PhotoBackground from "@/components/PhotoBackground";

export default function ForgotPasswordPage() {
  return (
    <>
      <PhotoBackground />
      <Suspense fallback={null}>
        <ForgotPasswordForm />
      </Suspense>
    </>
  );
}

function ForgotPasswordForm() {
  const expired = useSearchParams().get("expired") === "1";
  const [email, setEmail] = useState("");
  const [error, setError] = useState("");
  const [sent, setSent] = useState(false);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);

    const supabase = createClient();
    const { error: resetError } = await supabase.auth.resetPasswordForEmail(
      email,
      { redirectTo: `${window.location.origin}/auth/reset` }
    );

    setLoading(false);

    if (resetError) {
      setError(resetError.message);
      return;
    }

    setSent(true);
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4 py-8">
      <div className="w-full max-w-sm rounded-2xl bg-white p-8 shadow-lg">
        <h1 className="text-2xl font-bold text-ranch-green">Reset password</h1>

        {sent ? (
          <p className="mt-3 text-sm text-gray-600">
            If that email has an account, a reset link is on its way. If you
            don&apos;t see it in a few minutes, check your spam folder.
          </p>
        ) : (
          <>
            {expired && (
              <p className="mt-4 rounded-md bg-amber-50 p-3 text-sm text-amber-700">
                That link didn&apos;t work. It may have expired or already been
                used. Request a new one below.
              </p>
            )}
            <p className="mb-6 mt-1 text-sm text-gray-500">
              Enter your email and we&apos;ll send you a reset link.
            </p>
            <form onSubmit={handleSubmit} className="flex flex-col gap-3">
              <input
                type="email"
                placeholder="Email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="rounded-lg border border-gray-300 px-3 py-2 text-sm outline-none focus:border-ranch-green"
              />
              <button
                type="submit"
                disabled={loading}
                className="mt-2 rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
              >
                {loading ? "Sending..." : "Send reset link"}
              </button>
            </form>
          </>
        )}

        {error && <p className="mt-3 text-sm text-red-600">{error}</p>}

        <p className="mt-6 text-center text-sm">
          <Link href="/login" className="font-semibold text-ranch-green underline">
            Back to sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
