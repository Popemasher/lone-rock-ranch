import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Lone Rock Ranch",
  description: "Family portal for Lone Rock Ranch",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body className="min-h-screen font-sans text-ranch-brown">
        {children}
      </body>
    </html>
  );
}
