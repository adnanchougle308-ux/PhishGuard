
import Link from "next/link";
import Scanner from "@/components/Scanner";
import AuthNav from "@/components/AuthNav";

export default function ScannerPage() {
  return (
    <main className="mx-auto max-w-3xl px-5 pb-20 pt-8 sm:px-8">
      <div className="flex items-center justify-between"><Link href="/" className="text-sm text-soft underline underline-offset-4 hover:text-ink">← Back to home</Link><AuthNav /></div>

      <header className="mt-8 mb-8">
        <h1 className="font-display text-3xl font-semibold tracking-tight sm:text-4xl">
          Check a message, email, QR code or link
        </h1>

        <p className="mt-3 max-w-2xl text-base leading-7 text-soft">
          You’ll get a verdict, the reasons for it, and a list of anything we
          couldn’t verify.
        </p>
      </header>

      <Scanner />
    </main>
  );
}
