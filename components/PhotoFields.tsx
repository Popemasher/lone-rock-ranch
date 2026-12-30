import { EARLIEST_PHOTO, MAX_CAPTION, MAX_PEOPLE } from "@/lib/photos/photos";

const inputClass =
  "w-full rounded border border-gray-300 px-2 py-1 text-base outline-none focus:border-ranch-green sm:text-sm";

// The three optional details of a photo, for forms that read the fields by
// name and for lists that keep track of each change.
export default function PhotoFields({
  values,
  disabled,
  onChange,
}: {
  values: { caption: string; people: string; takenOn: string };
  disabled?: boolean;
  onChange?: (name: "caption" | "people" | "takenOn", value: string) => void;
}) {
  const field = (name: "caption" | "people" | "takenOn") => ({
    name,
    disabled,
    className: inputClass,
    ...(onChange
      ? {
          value: values[name],
          onChange: (event: { target: { value: string } }) => onChange(name, event.target.value),
        }
      : { defaultValue: values[name] }),
  });

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-2 text-xs text-gray-500">
      <label>
        Caption
        <input {...field("caption")} maxLength={MAX_CAPTION} />
      </label>
      <div className="grid gap-2 sm:grid-cols-[1fr_10rem]">
        <label className="min-w-0">
          Who&apos;s in it
          <input {...field("people")} maxLength={MAX_PEOPLE} />
        </label>
        <label className="min-w-0">
          Date taken
          <input {...field("takenOn")} type="date" min={EARLIEST_PHOTO} />
        </label>
      </div>
    </div>
  );
}
