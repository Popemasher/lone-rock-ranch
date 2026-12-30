"use server";

import { requireAdmin } from "@/lib/auth";
import { explainDriveError, testDrive } from "@/lib/photos/drive";

export type TestResult = { ok: boolean; message: string } | null;

export async function runDriveTest(): Promise<TestResult> {
  await requireAdmin();
  try {
    await testDrive();
    return {
      ok: true,
      message: "It works. The site saved a small test file, read it back, and removed it.",
    };
  } catch (error) {
    console.error(error);
    return { ok: false, message: explainDriveError(error) };
  }
}
