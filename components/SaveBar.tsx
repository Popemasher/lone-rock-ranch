import Link from "next/link";

// The Save button, Cancel link and error message at the end of a form.
export default function SaveBar({
  saving,
  error,
  cancelHref,
}: {
  saving: boolean;
  error: string;
  cancelHref: string;
}) {
  return (
    <div className="mt-4">
      {!saving && error && (
        <p role="alert" className="mb-3 text-sm text-red-600">{error}</p>
      )}
      <div className="flex items-center gap-4">
        <button
          type="submit"
          disabled={saving}
          className="rounded-lg bg-ranch-green px-4 py-2 text-sm font-semibold text-white hover:bg-green-800 disabled:opacity-60"
        >
          {saving ? "Saving..." : "Save"}
        </button>
        <Link href={cancelHref} className="text-sm text-gray-500 underline">
          Cancel
        </Link>
      </div>
    </div>
  );
}
