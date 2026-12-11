# 🧩 PhishGuard Extension — Install Guide

Install PhishGuard in **2 easy steps** on any Chromium browser. No build tools, no terminal, no
configuration — the `extension/` folder is fully self-contained.

---

## ✅ Step 1 — Download the project

1. Download the project ZIP:
   **https://github.com/abhishekaravindseeram/phishing-detection-extension/archive/refs/tags/v2.0.0.zip**
2. Extract it anywhere (e.g. `Downloads/phishing-detection-extension`).

---

## ✅ Step 2 — Load the extension

### Google Chrome
1. Open a new tab and go to **`chrome://extensions`**
2. Turn ON **Developer mode** (toggle in the top-right corner)
3. Click **Load unpacked**
4. Select the folder: **`intent-phishing-extension/extension`**
5. 🎉 The PhishGuard shield 🛡️ appears in your toolbar — pin it for easy access.

### Microsoft Edge
1. Go to **`edge://extensions`**
2. Enable **Developer mode** (left sidebar)
3. Click **Load unpacked** → select **`intent-phishing-extension/extension`**

### Brave / Opera / Arc / Vivaldi (all Chromium)
1. Open **`brave://extensions`** (or `opera://extensions`, etc.)
2. Enable **Developer mode**
3. **Load unpacked** → select **`intent-phishing-extension/extension`**

### Mozilla Firefox (temporary add-on)
1. Open **`about:debugging#/runtime/this-firefox`**
2. Click **Load Temporary Add-on…**
3. Pick the file **`intent-phishing-extension/extension/manifest.json`**

### Any other browser (no install at all)
Use the **Web Scanner** on the dashboard: **https://phishguard-three-lime.vercel.app/#scanner**
— same engine, works in every browser.

---

## 🏷️ What you get

| Feature | Description |
|---|---|
| Live toolbar badge | ✓ green (safe) · ! orange (warning) · ✕ red (phishing) per tab |
| Animated popup | Click the shield for the full risk report — animated gauge, attack type, URL breakdown |
| Page protection | Sensitive input shield + blur + countdown on dangerous pages |
| Cloud sync | Scans stream to the live dashboard at https://phishguard-three-lime.vercel.app |

## 🔄 Updating

Just replace the extracted folder with a newer version and press the **⟳ Reload** button
on the extension card in `chrome://extensions`.

## ❌ Uninstalling

`chrome://extensions` → find **PhishGuard** → **Remove**.

---

## 🛠️ Troubleshooting

- **"Manifest file is missing or unreadable"** — you selected the wrong folder. Make sure you pick
  `intent-phishing-extension/extension` (the folder that directly contains `manifest.json`).
- **Icons look default** — remove the extension, restart the browser and load it again.
- **Cloud sync shows offline** — the extension works fully offline; syncing resumes when the
  network is available.
