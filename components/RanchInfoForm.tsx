"use client";

import { useActionState } from "react";
import { saveRanchInfo } from "@/app/ranch-info/actions";
import { MAX_BODY, type Section } from "@/lib/ranch-info";
import SaveBar from "@/components/SaveBar";

export default function RanchInfoForm({ section, body }: { section: Section; body: string }) {
  const [state, formAction, saving] = useActionState(saveRanchInfo.bind(null, section.key), {
    error: "",
    body,
  });

  return (
    <form action={formAction}>
      <label htmlFor="body" className="text-sm font-medium">
        {section.hint}
      </label>
      <textarea
        id="body"
        name="body"
        rows={12}
        maxLength={MAX_BODY}
        defaultValue={state.body}
        aria-describedby="body-help"
        className="mt-1 w-full rounded-lg border border-gray-300 px-3 py-2 text-base outline-none focus:border-ranch-green"
      />
      <p id="body-help" className="mt-1 text-sm text-gray-500">
        Every approved member can read this. Phone numbers and web links can be tapped, and a
        Google Maps link shows as “Open the map”. Leave it empty to hide this section from
        members.
      </p>
      <SaveBar saving={saving} error={state.error} cancelHref="/ranch-info" />
    </form>
  );
}
