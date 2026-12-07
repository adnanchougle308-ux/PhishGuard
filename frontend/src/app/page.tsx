import Scanner from "@/components/Scanner";

const verdicts = [
  {
    name: "Phishing",
    bar: "bg-signal",
    meaning:
      "Strong signs of a scam, such as a lookalike domain or a sender that fails its checks.",
    action: "Don’t tap or reply. Report it at cybercrime.gov.in.",
  },
  {
    name: "Suspicious",
    bar: "bg-amber",
    meaning: "Some warning signs, but not enough to be sure.",
    action: "Skip the link. Open your bank’s app or website yourself instead.",
  },
  {
    name: "Safe",
    bar: "bg-ok",
    meaning: "Nothing wrong turned up in what we could check.",
    action:
      "Still take care with money requests. Safe means no problem found, not a guarantee.",
  },
  {
    name: "Cannot determine",
    bar: "bg-dim",
    meaning:
      "Key evidence was missing: a dead link, a blurry QR code or an email without headers.",
    action: "Confirm the sender another way, or send a clearer copy.",
  },
];

const doors = [
  {
    name: "Text messages",
    checks: [
      "Who sent it: a bank sender ID or a plain mobile number",
      "Pressure wording in English, Hindi, Marathi and Hinglish",
      "Where the link really goes",
    ],
  },
  {
    name: "Emails",
    checks: [
      "SPF, DKIM and DMARC results",
      "From address against reply-to address",
      "Links whose text hides a different address",
    ],
  },
  {
    name: "QR codes",
    checks: [
      "The address inside the code",
      "UPI payee name and amount",
      "Whether a “scan to receive money” request makes sense (it never does)",
    ],
  },
  {
    name: "Links and websites",
    checks: [
      "How old the domain is",
      "Redirects along the way",
      "Lookalikes of Indian banks, UPI apps and government portals",
    ],
  },
];

export default function Home() {
  return (
    <main className="min-h-screen bg-paper font-sans text-ink">
      <header className="mx-auto flex max-w-6xl items-baseline justify-between px-5 py-6 sm:px-8">
        <a href="/" className="font-display text-xl font-bold tracking-tight">
          PhishGuard India
        </a>
        <nav className="flex gap-6 text-sm text-soft">
          <a href="#verdicts" className="hover:text-ink">What the results mean</a>
          <a href="#doors" className="hidden hover:text-ink sm:inline">How we check</a>
          <a href="#lost-money" className="hover:text-ink">If you’ve lost money</a>
        </nav>
      </header>

      {/* Hero: headline and example on the left, the working checker on the right */}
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

          <figure className="mt-12 max-w-[34rem]">
            <figcaption className="mb-3 text-sm text-soft">
              A typical scam text, and what gives it away
            </figcaption>
            <p className="text-xs text-soft">+91 98XXX XXXXX</p>
            <div className="mt-1.5 rounded-[1.25rem] rounded-tl-md bg-rule px-5 py-4 text-[17px] leading-8 text-ink">
              Dear customer, your SBI YONO account{" "}
              <span className="mark" style={{ ["--d" as string]: "0.4s" }}>
                will be blocked today
              </span>
              . Complete KYC now:{" "}
              <span className="mark" style={{ ["--d" as string]: "1.1s" }}>
                http://sbi-kyc-verify.xyz/login
              </span>
            </div>
            <dl className="mt-5 space-y-3 text-[15px] leading-6">
              <div>
                <dt className="inline font-semibold">“Will be blocked today.”</dt>{" "}
                <dd className="inline text-soft">
                  Pushes you to act before you think. Banks rarely ask for KYC
                  through a link in a text.
                </dd>
              </div>
              <div>
                <dt className="inline font-semibold">The link.</dt>{" "}
                <dd className="inline text-soft">
                  It uses the SBI name, but it is not an official SBI address.
                </dd>
              </div>
              <div>
                <dt className="inline font-semibold">The sender.</dt>{" "}
                <dd className="inline text-soft">
                  An ordinary mobile number, not a bank sender ID.
                </dd>
              </div>
            </dl>
          </figure>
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
            A fake parking sticker and an SMS can point to the same website.
            We compare domains, hosting, page templates and wording across all
            four, so one report helps recognise the next.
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
          <p>PhishGuard India, a research project on detecting phishing campaigns.</p>
          <p>Results are an assessment, not a guarantee.</p>
        </div>
      </footer>
    </main>
  );
}