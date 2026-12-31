export type RanchDocument = {
  id: string;
  title: string;
  note: string;
  file_id: string;
  file_ext: string;
  file_name: string;
  file_added_at: string;
  // Meeting minutes are documents with a meeting date. Both are "YYYY-MM-DD",
  // and missing until the latest supabase/documents.sql has been run.
  meeting_date?: string | null;
  next_meeting_date?: string | null;
};

// These limits and types match supabase/documents.sql.
export const BUCKET = "documents";
export const MAX_TITLE = 150;
export const MAX_NOTE = 300;
export const MAX_FILE_NAME = 255;
export const MAX_FILE_MB = 25;
export const EARLIEST_MEETING = "1900-01-01";
export const LATEST_MEETING = "2199-12-31";

const WORD = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const EXCEL = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

// `opens` marks the kinds that browsers can show. Others are downloaded.
const TYPES: Record<string, { name: string; mime: string; opens: boolean }> = {
  pdf: { name: "PDF", mime: "application/pdf", opens: true },
  doc: { name: "Word", mime: "application/msword", opens: false },
  docx: { name: "Word", mime: WORD, opens: false },
  xls: { name: "Excel", mime: "application/vnd.ms-excel", opens: false },
  xlsx: { name: "Excel", mime: EXCEL, opens: false },
  jpg: { name: "Picture", mime: "image/jpeg", opens: true },
  jpeg: { name: "Picture", mime: "image/jpeg", opens: true },
  png: { name: "Picture", mime: "image/png", opens: true },
};

export const ACCEPT = Object.keys(TYPES)
  .map((ext) => `.${ext}`)
  .join(",");

export const fileType = (ext: string) => (Object.hasOwn(TYPES, ext) ? TYPES[ext] : undefined);

export const extensionOf = (fileName: string) =>
  fileName.includes(".") ? fileName.split(".").pop()!.toLowerCase() : "";

export const filePath = (file: Pick<RanchDocument, "file_id" | "file_ext">) =>
  `${file.file_id}.${file.file_ext}`;

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export const isId = (value: unknown): value is string =>
  typeof value === "string" && UUID.test(value);
