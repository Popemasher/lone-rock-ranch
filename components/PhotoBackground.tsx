import Image from "next/image";
import cove from "@/public/ranch-cove.jpg";

// Full-screen photo that stays put behind the page while it scrolls.
export default function PhotoBackground() {
  return (
    <div aria-hidden="true" className="fixed inset-0 -z-10">
      <Image
        src={cove}
        alt=""
        fill
        priority
        placeholder="blur"
        // On tall screens the photo is cropped, so it is drawn wider than the screen.
        sizes="(orientation: portrait) 150vw, 100vw"
        quality={55}
        className="object-cover object-[35%_50%]"
      />
    </div>
  );
}
