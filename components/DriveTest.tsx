"use client";

import { useActionState } from "react";
import { runDriveTest, type TestResult } from "@/app/admin/google-drive/actions";

export default function DriveTest() {
  const [result, test, testing] = useActionState<TestResult>(runDriveTest, null);

  return (
    <form action={test} className="flex flex-col items-start gap-2">
      <button
        disabled={testing}
        className="rounded-lg bg-ranch-green px-3 py-2 font-semibold text-white hover:bg-green-800 disabled:opacity-60"
      >
        {testing ? "Testing..." : "Test the connection"}
      </button>
      {result && (
        <p role="status" className={result.ok ? "text-ranch-green" : "text-red-600"}>
          {result.message}
        </p>
      )}
    </form>
  );
}
