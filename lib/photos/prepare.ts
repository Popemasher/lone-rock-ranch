// Runs in the browser. Makes the smaller copies that the site shows. Drawing a
// photo again keeps only the picture, so the copies carry no location or other
// hidden details from the camera.
const FULL_SIDE = 1920;
const THUMB_SIDE = 480;

export type Prepared = {
  full: Blob;
  thumb: Blob;
  width: number;
  height: number;
  takenOn: string;
};

function load(blob: Blob): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => {
      URL.revokeObjectURL(image.src);
      reject(new Error("unreadable"));
    };
    image.src = URL.createObjectURL(blob);
  });
}

// iPhone photos (HEIC) open only in Safari, so other browsers need a converter.
// It is large, and is fetched only when a photo needs it.
async function open(file: File): Promise<HTMLImageElement> {
  try {
    return await load(file);
  } catch (error) {
    if (!/hei[cf]/i.test(file.type) && !/\.hei[cf]$/i.test(file.name)) throw error;
    const { heicTo } = await import("heic-to/next");
    return load(await heicTo({ blob: file, type: "image/jpeg", quality: 0.95 }));
  }
}

async function shrink(image: HTMLImageElement, side: number, quality: number) {
  const scale = Math.min(1, side / Math.max(image.naturalWidth, image.naturalHeight));
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(image.naturalWidth * scale));
  canvas.height = Math.max(1, Math.round(image.naturalHeight * scale));
  const context = canvas.getContext("2d")!;
  context.fillStyle = "#fff"; // behind see-through pictures
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.imageSmoothingQuality = "high";
  context.drawImage(image, 0, 0, canvas.width, canvas.height);
  const blob = await new Promise<Blob | null>((resolve) =>
    canvas.toBlob(resolve, "image/jpeg", quality)
  );
  const size = { width: canvas.width, height: canvas.height };
  canvas.width = canvas.height = 0; // phones hold on to canvas memory otherwise
  if (!blob) throw new Error("unreadable");
  return { blob, ...size };
}

// The day the camera recorded, or "" if the file doesn't say.
async function dayTaken(file: File): Promise<string> {
  try {
    const { default: exifr } = await import("exifr");
    const details = await exifr.parse(file, {
      pick: ["DateTimeOriginal"],
      reviveValues: false,
    });
    const match = String(details?.DateTimeOriginal ?? "").match(/^(\d{4}):(\d\d):(\d\d)/);
    if (!match || match[1] < "1800") return "";
    const day = `${match[1]}-${match[2]}-${match[3]}`;
    return isNaN(Date.parse(day)) ? "" : day;
  } catch {
    return "";
  }
}

export async function prepare(file: File): Promise<Prepared> {
  const takenOn = await dayTaken(file);
  const image = await open(file);
  const full = await shrink(image, FULL_SIDE, 0.8);
  const thumb = await shrink(image, THUMB_SIDE, 0.75);
  URL.revokeObjectURL(image.src);
  return {
    full: full.blob,
    thumb: thumb.blob,
    width: full.width,
    height: full.height,
    takenOn,
  };
}
