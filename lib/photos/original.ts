// Runs in the browser. Sends a full-size original to the ranch's Google Drive
// through the site, in pieces small enough for the site's hosting to accept.
const PIECE = 4 * 1024 * 1024;
const TRIES = 4;

class Refused extends Error {}

async function send(url: string, init: RequestInit) {
  const response = await fetch(url, init);
  if (response.ok) return response.json();
  // Trying again only helps when the network or a server had a bad moment.
  if (response.status < 500) throw new Refused();
  throw new Error("Try again");
}

export async function saveOriginal(
  file: File,
  photoId: string,
  onProgress?: (fraction: number) => void
): Promise<boolean> {
  try {
    const { ticket } = await retry(() =>
      send("/photos/original", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ photoId, name: file.name, type: file.type, size: file.size }),
      })
    );
    let start = 0;
    let failures = 0;
    let ask = false; // after a failure, ask how much arrived before going on
    for (;;) {
      try {
        const answer = await send("/photos/original", {
          method: "PUT",
          headers: {
            "Content-Type": "application/octet-stream",
            "x-upload-ticket": ticket,
            "x-upload-start": String(start),
          },
          body: ask ? null : file.slice(start, start + PIECE),
        });
        if (answer.done) return true;
        if (answer.next > start) failures = 0;
        start = answer.next;
        ask = false;
        onProgress?.(start / file.size);
      } catch (error) {
        if (error instanceof Refused || ++failures >= TRIES) throw error;
        ask = true;
        await pause(failures);
      }
    }
  } catch {
    return false;
  }
}

const pause = (failures: number) =>
  new Promise((resolve) => setTimeout(resolve, 1000 * 2 ** failures));

async function retry<T>(action: () => Promise<T>): Promise<T> {
  for (let failures = 1; ; failures++) {
    try {
      return await action();
    } catch (error) {
      if (error instanceof Refused || failures >= TRIES) throw error;
      await pause(failures);
    }
  }
}
