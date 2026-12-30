"use client";

import { Suspense, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import Link from "next/link";
import { createClient } from "@/lib/supabase/client";
import PhotoBackground from "@/components/PhotoBackground";

export default function LoginPage() {
  return (
    <>
      <PhotoBackground />
      <Suspense fallback={null}>
        <LoginForm />
      </Suspense>
    </>
  );
}

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const infoMessage = searchParams.get("message");

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);

    const supabase = createClient();
    const { error: signInError } = await supabase.auth.signInWithPassword({
      email,
      password,
    });

    setLoading(false);

    if (signInError) {
      setError(signInError.message);
      return;
    }

    router.push("/");
    router.refresh();
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4 py-8">
      <div className="w-full max-w-sm rounded-2xl bg-white p-8 shadow-lg">
        <h1 className="text-2xl font-bold text-ranch-green">Lone Rock Ranch</h1>
        <p className="mb-6 mt-1 text-sm text-gray-500">Sign in to the family portal.</p>

        {infoMessage && (
          <p className="mb-4 rounded-md bg-amber-50 p-3 text-sm text-amber-700">
            {infoMessage}
          </p>
        )}

        <form onSubmit={handleSubmit} className="flex flex-col gap-3">
          <input
            type="email"
            placeholder="Email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="rounded-lg border border-gray-300 px-3 py-2 text-sm outline-none focus:border-ranch-green"
          />
          <input
            type="password"
            placeholder="Password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="rounded-lg border border-gray-300 px-3 py-2 text-sm outline-none focus:border-ranch-green"
          />
          <button
            type="submit"
            disabled={loading}
            className="mt-2 rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
          >
            {loading ? "Signing in..." : "Sign In"}
          </button>
        </form>

        {error && <p className="mt-3 text-sm text-red-600">{error}</p>}

        <p className="mt-4 text-center text-sm">
          <Link href="/forgot-password" className="text-gray-500 underline">
            Forgot your password?
          </Link>
        </p>

        <p className="mt-4 text-center text-sm text-gray-500">
          New to the ranch?{" "}
          <Link href="/signup" className="font-semibold text-ranch-green underline">
            Request access
          </Link>
        </p>
      </div>
    </div>
  );
}
