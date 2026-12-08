import Scanner from "@/components/Scanner";
import AuthNav from "@/components/AuthNav";
import Link from "next/link";

const verdicts = [
  {
    name: "Phishing",
    bar: "bg-signal",
    meaning: "A high confidence conclusion. The current rule based release does not issue this verdict.",
    action: "Use a bank or service’s official contact channel to verify the message.",
  },
  {
    name: "Suspicious",
    bar: "bg-amber",
    meaning: "Observable indicators were found, but they do not prove a phishing attack.",
    action: "Skip the link. Open your bank’s app or website yourself instead.",
  },
  {
    name: "Safe",
    bar: "bg-ok",
    meaning: "The current release does not issue a Safe verdict because it does not check live reputation or destination content.",
    action:
      "Still take care with money requests. Safe means no problem found, not a guarantee.",
  },
  {
    name: "Cannot determine",
    bar: "bg-dim",
    meaning:
      "Available evidence was insufficient for a stronger conclusion.",
    action: "Confirm the sender another way, or send a clearer copy.",
  },
];

const doors = [
  {
    name: "Text messages",
    checks: [
      "Observable pressure wording in the message",
      "Links and their visible domains",
      "Structural indicators in extracted URLs",
    ],
  },
  {
    name: "Emails",
    checks: [
      "Sender, reply-to, subject and authentication-results headers",
      "SPF, DKIM or DMARC only when results are present in the message headers",
      "URLs found in the text body; attachments are not opened",
    ],
  },
  {
    name: "QR codes",
    checks: [
      "The payload decoded from a supported QR image",
      "URL payloads are checked structurally without being opened",
      "Non-URL payloads are shown as unverified and never executed",
    ],
  },
  {
    name: "Links and websites",
    checks: [
      "URL syntax, scheme, IP literals, credentials and punycode",
      "Suspicious terms and known URL shorteners",
      "No redirect, domain-age, live-reputation or page-content check",
    ],
  },
];

export default function Home() {
  return (
    <main className="min-h-screen bg-paper font-sans text-ink">
      <header className="mx-auto flex max-w-6xl items-baseline justify-between px-5 py-6 sm:px-8">
        <Link href="/" className="font-display text-xl font-bold tracking-tight">
          PhishGuard India
        </Link>
        <nav className="flex items-center gap-6 text-sm text-soft">
          <a href="#verdicts" className="hover:text-ink">What the results mean</a>
          <a href="#doors" className="hidden hover:text-ink sm:inline">How we check</a>
          <a href="#lost-money" className="hover:text-ink">If you’ve lost money</a>
          <AuthNav />
        </nav>
      </header>

      {/* Hero: explanation on the left and the working checker on the right */}
      <section className="mx-auto grid max-w-6xl gap-12 px-5 pb-20 pt-8 sm:px-8 lg:grid-cols-[1fr_28rem] lg:gap-16 lg:pt-14">
        <div>
          <h1 className="font-display text-4xl font-bold leading-[1.05] tracking-tight sm:text-5xl lg:text-6xl">
            Got a text you’re not sure about? Check it before you tap.
          </h1>
          <p className="mt-6 max-w-[34rem] text-lg leading-8 text-soft">
            Paste a message, upload an email or a photo of a QR code, or enter
            a link. You get a verdict, the reasons for it, and a plain
            “cannot determine” when we don’t have enough to go on.
          </p>

          <div className="mt-12 max-w-[34rem] border-l-[3px] border-rule pl-5">
            <h2 className="font-display text-xl font-semibold">Evidence from your submission</h2>
            <p className="mt-3 leading-7 text-soft">
              No sample content is preloaded. Each result comes from an item you submit and lists the checks the current system could perform.
            </p>
          </div>
        </div>

        <div className="lg:pt-2">
          <Scanner />
        </div>
      </section>

      {/* Verdicts: a reference table, since each row carries different advice */}
      <section id="verdicts" className="border-t border-rule">
        <div className="mx-auto max-w-6xl px-5 py-20 sm:px-8">
          <h2 className="max-w-xl font-display text-3xl font-bold tracking-tight sm:text-4xl">
            Four results, and what to do with each
          </h2>
          <div className="mt-10 divide-y divide-rule border-y border-rule">
            {verdicts.map((v) => (
              <div
                key={v.name}
                className="grid gap-2 py-6 md:grid-cols-[13rem_1fr_1fr] md:gap-10"
              >
                <p className="flex items-center gap-3 font-display text-xl font-semibold">
                  <span className={`h-5 w-1 ${v.bar}`} aria-hidden="true" />
                  {v.name}
                </p>
                <p className="leading-7 text-soft">{v.meaning}</p>
                <p className="leading-7">{v.action}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Channels: what is actually inspected for each */}
      <section id="doors" className="border-t border-rule bg-panel">
        <div className="mx-auto max-w-6xl px-5 py-20 sm:px-8">
          <h2 className="max-w-2xl font-display text-3xl font-bold tracking-tight sm:text-4xl">
            The same scam often arrives by text, email and QR code
          </h2>
          <p className="mt-5 max-w-[38rem] text-lg leading-8 text-soft">
            Related submissions are grouped only when they share an exact
            extracted domain. Broader sender, hosting and content matching is
            not available in this release.
          </p>
          <div className="mt-12 grid gap-x-10 gap-y-10 sm:grid-cols-2 lg:grid-cols-4">
            {doors.map((d) => (
              <div key={d.name} className="border-t-2 border-ink pt-4">
                <h3 className="font-display text-xl font-semibold">{d.name}</h3>
                <ul className="mt-3 space-y-2.5 text-[15px] leading-6 text-soft">
                  {d.checks.map((c) => (
                    <li key={c}>{c}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Honesty and help */}
      <section id="lost-money" className="border-t border-rule">
        <div className="mx-auto grid max-w-6xl gap-12 px-5 py-20 sm:px-8 md:grid-cols-2">
          <div>
            <h2 className="font-display text-3xl font-bold tracking-tight sm:text-4xl">
              When it isn’t sure, it says so
            </h2>
            <p className="mt-5 max-w-[34rem] text-lg leading-8 text-soft">
              A wrong “safe” can cost someone their savings. If a link is dead
              or a QR photo is too blurry to read, you’ll see “cannot
              determine” and exactly what we couldn’t check, instead of a
              confident guess.
            </p>
          </div>
          <div className="self-start border-l-[3px] border-signal bg-panel p-6">
            <h3 className="font-display text-xl font-semibold">
              If you’ve already lost money
            </h3>
            <p className="mt-3 leading-7">
              Call <strong>1930</strong>, the national cyber crime helpline, as
              soon as you can. Then report at cybercrime.gov.in and tell your
              bank. Speed matters: transfers are easier to stop in the first
              hours.
            </p>
          </div>
        </div>
      </section>

      <footer className="border-t border-rule">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-5 py-8 text-sm text-soft sm:flex-row sm:justify-between sm:px-8">
          <p>PhishGuard India, an evidence-first phishing research application.</p>
          <p>Results are an assessment, not a guarantee.</p>
        </div>
      </footer>
    </main>
  );
}
