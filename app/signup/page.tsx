"use client";

import { useState } from "react";
import Link from "next/link";
import { createClient } from "@/lib/supabase/client";
import PhotoBackground from "@/components/PhotoBackground";

export default function SignupPage() {
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);

    const supabase = createClient();
    const { error: signUpError } = await supabase.auth.signUp({
      email,
      password,
      options: {
        data: { full_name: fullName },
      },
    });

    setLoading(false);

    if (signUpError) {
      setError(signUpError.message);
      return;
    }

    setSubmitted(true);
  }

  if (submitted) {
    return (
      <div className="flex min-h-screen items-center justify-center px-4 py-8">
        <PhotoBackground />
        <div className="w-full max-w-sm rounded-2xl bg-white p-8 text-center shadow-lg">
          <h1 className="text-xl font-bold text-ranch-green">Request sent</h1>
          <p className="mt-3 text-sm text-gray-600">
            Check your email to confirm your address, including your spam
            folder. Once confirmed, an administrator still needs to approve
            your access before you can sign in.
          </p>
          <Link href="/login" className="mt-6 inline-block text-sm font-semibold text-ranch-green underline">
            Back to sign in
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4 py-8">
      <PhotoBackground />
      <div className="w-full max-w-sm rounded-2xl bg-white p-8 shadow-lg">
        <h1 className="text-2xl font-bold text-ranch-green">Request Access</h1>
        <p className="mb-6 mt-1 text-sm text-gray-500">
          Fill this out to request access to the Lone Rock Ranch portal.
        </p>

        <form onSubmit={handleSubmit} className="flex flex-col gap-3">
          <input
            type="text"
            placeholder="Full name"
            required
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
            className="rounded-lg border border-gray-300 px-3 py-2 text-sm outline-none focus:border-ranch-green"
          />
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
            placeholder="Choose a password"
            required
            minLength={6}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="rounded-lg border border-gray-300 px-3 py-2 text-sm outline-none focus:border-ranch-green"
          />
          <button
            type="submit"
            disabled={loading}
            className="mt-2 rounded-lg bg-ranch-green px-3 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
          >
            {loading ? "Submitting..." : "Request Access"}
          </button>
        </form>

        {error && <p className="mt-3 text-sm text-red-600">{error}</p>}

        <p className="mt-6 text-center text-sm text-gray-500">
          Already approved?{" "}
          <Link href="/login" className="font-semibold text-ranch-green underline">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
