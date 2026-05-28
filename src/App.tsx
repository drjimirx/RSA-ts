import { useState } from "react";
import {
  generateKeyPair,
  encryptText,
  decryptText,
  keyToString,
  parseKeyString,
  type RSAKeyPair,
} from "./lib/rsa";

type TabKey = "generate" | "encrypt" | "decrypt";

const KEY_SIZES = [256, 512, 1024, 2048];

function classNames(...c: (string | false | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        } catch {
          /* ignore */
        }
      }}
      className="rounded-md border border-slate-700 bg-slate-800/60 px-3 py-1 text-xs font-medium text-slate-200 transition hover:bg-slate-700/60"
    >
      {copied ? "Copied!" : label}
    </button>
  );
}

function Tab({
  active,
  onClick,
  children,
  icon,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
  icon: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      className={classNames(
        "flex flex-1 items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium transition",
        active
          ? "bg-gradient-to-r from-indigo-500 to-violet-500 text-white shadow-lg shadow-indigo-900/40"
          : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
      )}
    >
      {icon}
      {children}
    </button>
  );
}

export default function App() {
  const [tab, setTab] = useState<TabKey>("generate");

  // Key generation state
  const [keySize, setKeySize] = useState<number>(512);
  const [generating, setGenerating] = useState(false);
  const [keyPair, setKeyPair] = useState<RSAKeyPair | null>(null);
  const [genTime, setGenTime] = useState<number | null>(null);

  // Encryption state
  const [encPubN, setEncPubN] = useState("");
  const [encPubE, setEncPubE] = useState("");
  const [plaintext, setPlaintext] = useState("");
  const [ciphertext, setCiphertext] = useState("");
  const [encError, setEncError] = useState("");

  // Decryption state
  const [decPrivN, setDecPrivN] = useState("");
  const [decPrivD, setDecPrivD] = useState("");
  const [decInput, setDecInput] = useState("");
  const [decOutput, setDecOutput] = useState("");
  const [decError, setDecError] = useState("");

  const publicKeyString = keyPair
    ? keyToString({ n: keyPair.n, e: keyPair.e })
    : "";
  const privateKeyString = keyPair
    ? keyToString({ n: keyPair.n, d: keyPair.d })
    : "";

  async function handleGenerate() {
    setGenerating(true);
    setKeyPair(null);
    setGenTime(null);
    // Yield to UI before heavy work
    await new Promise((r) => setTimeout(r, 30));
    try {
      const t0 = performance.now();
      const kp = generateKeyPair(keySize);
      const t1 = performance.now();
      setKeyPair(kp);
      setGenTime(t1 - t0);
    } catch (e) {
      console.error(e);
    } finally {
      setGenerating(false);
    }
  }

  function useKeysForEncrypt() {
    if (!keyPair) return;
    setEncPubN(keyPair.n.toString(16));
    setEncPubE(keyPair.e.toString(16));
    setTab("encrypt");
  }

  function useKeysForDecrypt() {
    if (!keyPair) return;
    setDecPrivN(keyPair.n.toString(16));
    setDecPrivD(keyPair.d.toString(16));
    setTab("decrypt");
  }

  function handleEncrypt() {
    setEncError("");
    setCiphertext("");
    try {
      if (!encPubN.trim() || !encPubE.trim())
        throw new Error("Please provide both n and e of the public key.");
      const n = BigInt("0x" + encPubN.trim().replace(/^0x/, ""));
      const e = BigInt("0x" + encPubE.trim().replace(/^0x/, ""));
      if (n <= 1n) throw new Error("Modulus n must be > 1.");
      if (e <= 1n) throw new Error("Exponent e must be > 1.");
      const ct = encryptText(plaintext, n, e);
      setCiphertext(ct);
    } catch (err: any) {
      setEncError(err?.message ?? String(err));
    }
  }

  function handleDecrypt() {
    setDecError("");
    setDecOutput("");
    try {
      if (!decPrivN.trim() || !decPrivD.trim())
        throw new Error("Please provide both n and d of the private key.");
      const n = BigInt("0x" + decPrivN.trim().replace(/^0x/, ""));
      const d = BigInt("0x" + decPrivD.trim().replace(/^0x/, ""));
      if (n <= 1n) throw new Error("Modulus n must be > 1.");
      const pt = decryptText(decInput, n, d);
      setDecOutput(pt);
    } catch (err: any) {
      setDecError(err?.message ?? String(err));
    }
  }

  function loadPublicKeyFromText(text: string) {
    try {
      const parsed = parseKeyString(text);
      if (parsed.n) setEncPubN(parsed.n.toString(16));
      if (parsed.e) setEncPubE(parsed.e.toString(16));
    } catch {
      /* ignore */
    }
  }

  function loadPrivateKeyFromText(text: string) {
    try {
      const parsed = parseKeyString(text);
      if (parsed.n) setDecPrivN(parsed.n.toString(16));
      if (parsed.d) setDecPrivD(parsed.d.toString(16));
    } catch {
      /* ignore */
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 bg-[radial-gradient(ellipse_at_top,_rgba(99,102,241,0.15),_transparent_50%),radial-gradient(ellipse_at_bottom,_rgba(139,92,246,0.1),_transparent_50%)] text-slate-100">
      <div className="mx-auto max-w-5xl px-4 py-10 sm:px-6 lg:px-8">
        {/* Header */}
        <header className="mb-10 text-center">
          <div className="mb-4 inline-flex h-14 w-14 items-center justify-center rounded-2xl bg-gradient-to-br from-indigo-500 to-violet-600 shadow-lg shadow-indigo-900/50">
            <svg
              className="h-7 w-7 text-white"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth={2}
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x="3" y="11" width="18" height="11" rx="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <h1 className="bg-gradient-to-r from-indigo-300 via-violet-300 to-fuchsia-300 bg-clip-text text-4xl font-bold tracking-tight text-transparent sm:text-5xl">
            RSA Encryption Lab
          </h1>
          <p className="mt-3 text-sm text-slate-400 sm:text-base">
            Generate RSA key pairs, encrypt text with a public key, and decrypt
            with a private key — all in your browser.
          </p>
        </header>

        {/* Tabs */}
        <div className="mb-6 flex gap-2 rounded-xl border border-slate-800 bg-slate-900/50 p-1.5 backdrop-blur">
          <Tab
            active={tab === "generate"}
            onClick={() => setTab("generate")}
            icon={
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                <circle cx="12" cy="12" r="3" />
                <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h0a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h0a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v0a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
              </svg>
            }
          >
            Generate Keys
          </Tab>
          <Tab
            active={tab === "encrypt"}
            onClick={() => setTab("encrypt")}
            icon={
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                <rect x="3" y="11" width="18" height="11" rx="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
            }
          >
            Encrypt
          </Tab>
          <Tab
            active={tab === "decrypt"}
            onClick={() => setTab("decrypt")}
            icon={
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                <rect x="3" y="11" width="18" height="11" rx="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                <path d="M12 16v-3" />
              </svg>
            }
          >
            Decrypt
          </Tab>
        </div>

        {/* Generate tab */}
        {tab === "generate" && (
          <section className="space-y-6 rounded-2xl border border-slate-800 bg-slate-900/40 p-6 shadow-2xl shadow-black/30 backdrop-blur">
            <div>
              <h2 className="text-lg font-semibold text-white">Key Generator</h2>
              <p className="mt-1 text-sm text-slate-400">
                Generates two large random primes (p, q) and derives the public
                key (n, e) and private key (n, d).
              </p>
            </div>

            <div className="flex flex-wrap items-end gap-4">
              <div>
                <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                  Key size
                </label>
                <div className="flex gap-2">
                  {KEY_SIZES.map((sz) => (
                    <button
                      key={sz}
                      onClick={() => setKeySize(sz)}
                      className={classNames(
                        "rounded-lg border px-3 py-2 text-sm font-medium transition",
                        keySize === sz
                          ? "border-indigo-500 bg-indigo-500/20 text-indigo-200"
                          : "border-slate-700 bg-slate-800/40 text-slate-300 hover:border-slate-600"
                      )}
                    >
                      {sz} bits
                    </button>
                  ))}
                </div>
              </div>

              <button
                onClick={handleGenerate}
                disabled={generating}
                className="ml-auto inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-indigo-500 to-violet-500 px-5 py-2.5 text-sm font-semibold text-white shadow-lg shadow-indigo-900/40 transition hover:from-indigo-400 hover:to-violet-400 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {generating ? (
                  <>
                    <svg className="h-4 w-4 animate-spin" viewBox="0 0 24 24" fill="none">
                      <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth={3} opacity={0.3} />
                      <path d="M22 12a10 10 0 0 1-10 10" stroke="currentColor" strokeWidth={3} strokeLinecap="round" />
                    </svg>
                    Generating...
                  </>
                ) : (
                  <>
                    <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                      <path d="M21 2v6h-6" />
                      <path d="M3 12a9 9 0 0 1 15-6.7L21 8" />
                      <path d="M3 22v-6h6" />
                      <path d="M21 12a9 9 0 0 1-15 6.7L3 16" />
                    </svg>
                    Generate Key Pair
                  </>
                )}
              </button>
            </div>

            {keySize >= 1024 && (
              <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                ⚠ {keySize}-bit generation runs entirely in your browser and may
                take several seconds. 2048-bit can take 30s+.
              </p>
            )}

            {keyPair && (
              <div className="space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-3">
                  <div className="text-sm text-emerald-200">
                    ✓ Generated {keyPair.bits}-bit key pair
                    {genTime !== null && (
                      <span className="ml-2 text-emerald-300/70">
                        in {(genTime / 1000).toFixed(2)}s
                      </span>
                    )}
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={useKeysForEncrypt}
                      className="rounded-md bg-emerald-500/20 px-3 py-1 text-xs font-medium text-emerald-200 hover:bg-emerald-500/30"
                    >
                      Use for Encrypt →
                    </button>
                    <button
                      onClick={useKeysForDecrypt}
                      className="rounded-md bg-emerald-500/20 px-3 py-1 text-xs font-medium text-emerald-200 hover:bg-emerald-500/30"
                    >
                      Use for Decrypt →
                    </button>
                  </div>
                </div>

                <KeyCard
                  title="Public Key"
                  subtitle="Share this — used to encrypt."
                  accent="indigo"
                  fields={[
                    { label: "n (modulus)", value: keyPair.n.toString(16) },
                    { label: "e (exponent)", value: keyPair.e.toString(16) },
                  ]}
                  fullText={publicKeyString}
                />

                <KeyCard
                  title="Private Key"
                  subtitle="Keep this secret — used to decrypt."
                  accent="rose"
                  fields={[
                    { label: "n (modulus)", value: keyPair.n.toString(16) },
                    { label: "d (private exponent)", value: keyPair.d.toString(16) },
                  ]}
                  fullText={privateKeyString}
                />

                <details className="rounded-lg border border-slate-800 bg-slate-950/40 p-4 text-sm">
                  <summary className="cursor-pointer font-medium text-slate-300">
                    Show internal primes (p, q)
                  </summary>
                  <div className="mt-3 space-y-3">
                    <Field label="p" value={keyPair.p.toString(16)} />
                    <Field label="q" value={keyPair.q.toString(16)} />
                  </div>
                </details>
              </div>
            )}
          </section>
        )}

        {/* Encrypt tab */}
        {tab === "encrypt" && (
          <section className="space-y-6 rounded-2xl border border-slate-800 bg-slate-900/40 p-6 shadow-2xl shadow-black/30 backdrop-blur">
            <div>
              <h2 className="text-lg font-semibold text-white">Encrypt Text</h2>
              <p className="mt-1 text-sm text-slate-400">
                Provide a public key (n, e) and the plaintext to encrypt.
              </p>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <LabeledInput
                label="Public modulus n (hex)"
                value={encPubN}
                onChange={setEncPubN}
                placeholder="e.g. c1a3f5..."
              />
              <LabeledInput
                label="Public exponent e (hex)"
                value={encPubE}
                onChange={setEncPubE}
                placeholder="10001"
              />
            </div>

            <details className="rounded-lg border border-slate-800 bg-slate-950/40 p-3 text-sm">
              <summary className="cursor-pointer text-slate-400">
                Or paste a full public key block
              </summary>
              <textarea
                className="mt-3 h-24 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 focus:border-indigo-500 focus:outline-none"
                placeholder={"n=...\ne=10001"}
                onChange={(ev) => loadPublicKeyFromText(ev.target.value)}
              />
            </details>

            <div>
              <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                Plaintext
              </label>
              <textarea
                className="h-32 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none"
                value={plaintext}
                onChange={(ev) => setPlaintext(ev.target.value)}
                placeholder="Type a secret message..."
              />
            </div>

            <button
              onClick={handleEncrypt}
              className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-indigo-500 to-violet-500 px-5 py-2.5 text-sm font-semibold text-white shadow-lg shadow-indigo-900/40 hover:from-indigo-400 hover:to-violet-400"
            >
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                <rect x="3" y="11" width="18" height="11" rx="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
              Encrypt
            </button>

            {encError && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">
                {encError}
              </div>
            )}

            {ciphertext && (
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
                    Ciphertext
                  </label>
                  <CopyButton text={ciphertext} />
                </div>
                <textarea
                  readOnly
                  className="h-40 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300 focus:outline-none"
                  value={ciphertext}
                />
              </div>
            )}
          </section>
        )}

        {/* Decrypt tab */}
        {tab === "decrypt" && (
          <section className="space-y-6 rounded-2xl border border-slate-800 bg-slate-900/40 p-6 shadow-2xl shadow-black/30 backdrop-blur">
            <div>
              <h2 className="text-lg font-semibold text-white">Decrypt Text</h2>
              <p className="mt-1 text-sm text-slate-400">
                Provide a private key (n, d) and the ciphertext to decrypt.
              </p>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <LabeledInput
                label="Modulus n (hex)"
                value={decPrivN}
                onChange={setDecPrivN}
                placeholder="e.g. c1a3f5..."
              />
              <LabeledInput
                label="Private exponent d (hex)"
                value={decPrivD}
                onChange={setDecPrivD}
                placeholder="e.g. 9a2..."
              />
            </div>

            <details className="rounded-lg border border-slate-800 bg-slate-950/40 p-3 text-sm">
              <summary className="cursor-pointer text-slate-400">
                Or paste a full private key block
              </summary>
              <textarea
                className="mt-3 h-24 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-200 focus:border-indigo-500 focus:outline-none"
                placeholder={"n=...\nd=..."}
                onChange={(ev) => loadPrivateKeyFromText(ev.target.value)}
              />
            </details>

            <div>
              <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
                Ciphertext
              </label>
              <textarea
                className="h-32 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
                value={decInput}
                onChange={(ev) => setDecInput(ev.target.value)}
                placeholder="RSA1:..."
              />
            </div>

            <button
              onClick={handleDecrypt}
              className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-indigo-500 to-violet-500 px-5 py-2.5 text-sm font-semibold text-white shadow-lg shadow-indigo-900/40 hover:from-indigo-400 hover:to-violet-400"
            >
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                <rect x="3" y="11" width="18" height="11" rx="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                <path d="M12 16v-3" />
              </svg>
              Decrypt
            </button>

            {decError && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200">
                {decError}
              </div>
            )}

            {decOutput && (
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <label className="block text-xs font-medium uppercase tracking-wider text-slate-400">
                    Decrypted Plaintext
                  </label>
                  <CopyButton text={decOutput} />
                </div>
                <textarea
                  readOnly
                  className="h-32 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-emerald-300 focus:outline-none"
                  value={decOutput}
                />
              </div>
            )}
          </section>
        )}

        <footer className="mt-10 text-center text-xs text-slate-500">
          Educational tool — pure JavaScript BigInt, textbook RSA without
          padding. Don't use for real secrets.
        </footer>
      </div>
    </div>
  );
}

function LabeledInput({
  label,
  value,
  onChange,
  placeholder,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
}) {
  return (
    <div>
      <label className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400">
        {label}
      </label>
      <input
        type="text"
        value={value}
        onChange={(ev) => onChange(ev.target.value)}
        placeholder={placeholder}
        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
      />
    </div>
  );
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="mb-1 flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
          {label}
        </span>
        <CopyButton text={value} />
      </div>
      <div className="max-h-32 overflow-auto rounded-md border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs leading-relaxed text-slate-300">
        {value}
      </div>
    </div>
  );
}

function KeyCard({
  title,
  subtitle,
  accent,
  fields,
  fullText,
}: {
  title: string;
  subtitle: string;
  accent: "indigo" | "rose";
  fields: { label: string; value: string }[];
  fullText: string;
}) {
  const accentMap = {
    indigo: "border-indigo-500/30 bg-indigo-500/5",
    rose: "border-rose-500/30 bg-rose-500/5",
  } as const;
  const dotMap = {
    indigo: "bg-indigo-400",
    rose: "bg-rose-400",
  } as const;
  return (
    <div className={`rounded-xl border ${accentMap[accent]} p-5`}>
      <div className="mb-4 flex items-start justify-between">
        <div>
          <div className="flex items-center gap-2">
            <span className={`h-2 w-2 rounded-full ${dotMap[accent]}`} />
            <h3 className="font-semibold text-white">{title}</h3>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>
        </div>
        <CopyButton text={fullText} label="Copy full key" />
      </div>
      <div className="space-y-3">
        {fields.map((f) => (
          <Field key={f.label} {...f} />
        ))}
      </div>
    </div>
  );
}
