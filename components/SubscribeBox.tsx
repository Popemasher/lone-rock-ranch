"use client";

import { useState } from "react";

export default function SubscribeBox({ host, path }: { host: string; path: string }) {
  const [copied, setCopied] = useState(false);
  const link = `https://${host}${path}`;
  const webcal = `webcal://${host}${path}`;

  return (
    <details className="mt-8 rounded-2xl bg-white p-5 shadow">
      <summary className="cursor-pointer font-semibold text-ranch-brown">
        See this calendar on your own phone or computer
      </summary>
      <div className="mt-4 flex flex-col gap-4 text-sm">
        <div className="flex flex-wrap gap-3">
          <a
            href={webcal}
            className="rounded-lg bg-ranch-green px-3 py-2 font-semibold text-white hover:bg-green-800"
          >
            iPhone, iPad or Mac
          </a>
          <a
            href={`https://calendar.google.com/calendar/r?cid=${encodeURIComponent(webcal)}`}
            target="_blank"
            rel="noreferrer"
            className="rounded-lg bg-ranch-green px-3 py-2 font-semibold text-white hover:bg-green-800"
          >
            Google Calendar
          </a>
          <button
            type="button"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(link);
                setCopied(true);
              } catch {
                setCopied(false);
              }
            }}
            className="rounded-lg border border-ranch-green px-3 py-2 font-semibold text-ranch-green"
          >
            {copied ? "Copied" : "Copy link"}
          </button>
        </div>
        <p>
          For Outlook, Yahoo and other calendars, copy the link and paste it where the app
          offers to subscribe to a calendar or add one from the internet:
        </p>
        <input
          readOnly
          value={link}
          aria-label="Your calendar link"
          onFocus={(e) => e.currentTarget.select()}
          className="w-full rounded-lg border border-gray-300 px-3 py-2 text-xs"
        />
        <p className="text-gray-500">
          This link is yours alone. Anyone who has it can see the calendar, so please don&apos;t
          share it. Your calendar app checks for changes on its own schedule, which can take a
          day. To add an event, use the Add event button on this page.
        </p>
      </div>
    </details>
  );
}
