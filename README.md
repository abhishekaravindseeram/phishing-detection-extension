# 🛡️ PhishGuard — Intent-Aware Phishing Detection System

A production-ready **Chrome / Chromium extension + web dashboard** that detects phishing URLs using
intelligent intent analysis, brand impersonation detection, and real-time risk scoring — with a
beautiful animated UI and live cloud telemetry powered by **Supabase** and **Vercel**.

![version](https://img.shields.io/badge/version-2.0.0-blueviolet) ![manifest](https://img.shields.io/badge/manifest-v3-green) ![supabase](https://img.shields.io/badge/database-Supabase-3ecf8e) ![vercel](https://img.shields.io/badge/deploy-Vercel-black)

---

## 🌐 Live Links

| What | Link |
|---|---|
| 🌍 **Web App / Live Dashboard** | https://phishguard-three-lime.vercel.app |
| 📦 **Download whole project (ZIP)** | https://github.com/abhishekaravindseeram/phishing-detection-extension/archive/refs/tags/v2.0.0.zip |
| ⭐ **GitHub repository** | https://github.com/abhishekaravindseeram/phishing-detection-extension |

---

## ⚡ Install the extension (2 easy steps — any Chromium browser)

> Works with **Google Chrome, Microsoft Edge, Brave, Opera, Arc** and every Chromium-based browser.
> No build tools, no npm, no configuration needed.

1. **Download & extract** the project
   ([ZIP download](https://github.com/abhishekaravindseeram/phishing-detection-extension/archive/refs/tags/v2.0.0.zip)).
2. **Load it:**
   - Chrome / Edge / Brave / Opera: open `chrome://extensions` (or `edge://extensions`),
     enable **Developer mode**, click **Load unpacked** and select the
     `intent-phishing-extension/extension` folder. ✅ Done!
   - Firefox: open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** →
     pick `intent-phishing-extension/extension/manifest.json`.

That's it — the 🛡️ shield icon appears in your toolbar with a live risk badge (✓ / ! / ✕) on every page.

**Any other browser?** Use the [Web Scanner](https://phishguard-three-lime.vercel.app/#scanner) —
the same detection engine, zero installation.

See [`intent-phishing-extension/INSTALL.md`](intent-phishing-extension/INSTALL.md) for a step-by-step
guide with screenshots-level detail.

---

## ✨ What's new in v2.0

- 🎨 **Aurora design system** — glassmorphism cards, flowing gradient animations, animated risk
  gauge, shimmer titles, staggered entrances and micro-interactions everywhere.
- ☁️ **Supabase cloud sync** — every scan streams to a live Postgres database (Row Level Security
  protected) and appears on the web dashboard's Live Threat Feed.
- 🌍 **Web app on Vercel** — landing page + live stats + a full web URL scanner for any browser.
- 🧩 **Self-contained extension folder** — proper PNG icons (16/48/128), fixed manifest,
  MV3 service-worker module wiring. Just "Load unpacked" and go.
- 🏷️ **Live toolbar badge** — ✓ safe / ! warning / ✕ blocked, colour-coded per tab.

---

## 🧠 Detection features

1. **URL Analysis Engine** — domain length, subdomain depth, special characters, Shannon entropy
   (random-looking domains), suspicious TLDs, punycode, heavy encoding, IP hosts, `@`-trick URLs.
2. **Intent Detection Engine (core)** — brand keywords (PayPal, Google, Amazon, SBI, Paytm…),
   action words (login, verify, update…), urgency words (urgent, now, limited…) and attack
   classification:
   - 👑 **Authority Attack** — impersonates trusted institutions
   - ⏱️ **Urgency Attack** — artificial time pressure
   - 😨 **Fear/Panic Attack** — threats and alarming language
   - 💰 **Greed Trap** — unrealistic rewards
3. **Risk Scoring** — weighted 0–100 score with three verdicts:
   - 🔴 **BLOCK** (≥ 70) — hard stop, page blurred
   - 🟠 **WARNING** (30–69) — user choice, inputs protected
   - 🟢 **SAFE** (< 30) — allow with soft notification
4. **Protection** — sensitive input shield (password/credit-card fields), auto safe-mode blur,
   human-delay countdown against urgency attacks, visual URL breakdown with suspicious parts
   highlighted.

---

## 🗂️ Project structure

```
phishing-detection-extension
├── intent-phishing-extension/
│   ├── extension/              # ✅ THE installable extension (self-contained)
│   │   ├── manifest.json       #    Chrome MV3 manifest
│   │   ├── background.js       #    Service worker: analysis + Supabase sync
│   │   ├── content.js          #    Page protection & input shield
│   │   ├── popup.html/.js      #    Animated popup UI
│   │   ├── styles.css          #    Aurora design system
│   │   ├── config.js           #    Shared engine configuration
│   │   └── icons/              #    PNG icons 16/48/128
│   ├── core/                   # Shared analysis core (config, analyzer, intent, risk)
│   ├── INSTALL.md              # Step-by-step install guide
│   └── SETUP.md
├── web/                        # 🌍 Vercel web app (landing + dashboard + scanner)
│   ├── index.html
│   └── assets/{css,js,img}/    # Aurora UI, standalone scanner engine, Supabase client
└── README.md
```

---

## ☁️ Cloud architecture

```
Chrome extension ──┐                          ┌──> phishguard-three-lime.vercel.app
                   ├──> Supabase Postgres <───┤     (live stats, threat feed,
Web scanner ───────┘    (scan_logs table)      │      web URL scanner)
                                               └──> REST API (anon key + RLS)
```

- **Database:** Supabase Postgres — `scan_logs` (url, hostname, risk_score, risk_level, decision,
  attack_type, factors, source) + `community_reports`, both protected by Row Level Security with
  public `anon`/publishable key insert+select policies.
- **Hosting:** Vercel — static web app with the standalone scanner engine.
- The anon key shipped in client code is a *public, publishable* key — that's by design; RLS
  protects the data. Never ship the `service_role` key anywhere.

---

## 📊 Datasets

The detection engine is **rule/heuristic based** (brand lexicons, attack-pattern lexicons,
structural heuristics) and ships with its word-lists built into `core/config.js`.
The repository does not include any external dataset files, so there is **nothing to update** —
the lexicons are maintained in code.

---

## 🔒 Privacy

- Scan telemetry contains only the URL, hostname, score/verdict and detected factor names.
- No cookies, page contents, form values or personal data are collected.
- Web-scan results are public on the community feed (URL strings only).

## License

See [LICENSE](LICENSE).
