# PhishShield

PhishShield is a responsive web app that analyzes URLs for common phishing indicators. It assigns a risk score, explains the signals behind it, and offers recommendations for handling suspicious links.

## Features

- Checks 11 categories of URL signals, including HTTP, IP addresses in place of domain names, known shorteners, Punycode, user information in the URL, suspicious top-level domains, excessive subdomains or separators, suspicious keywords, brand look-alikes, and URL length.
- Displays a score from 0 to 100, a signal-by-signal breakdown, and safety recommendations. The dashboard labels scores of 0–30 **Safe**, 31–70 **Suspicious**, and 71–100 **High Risk**.
- Includes quick-scan presets and keeps the last 10 distinct scanned URLs in browser history for rescanning. The history can be cleared from the dashboard.
- Offers light and dark themes and remembers the selected theme in the browser.

## Stack and architecture

| Component | Implementation |
| --- | --- |
| Frontend | HTML, CSS, and vanilla JavaScript in `index.html`, `style.css`, and `script.js` |
| Backend | Node.js and Express 4 in `server.js`. The server serves the dashboard and runs the URL heuristics. |
| API | The browser sends JSON with a `url` string to `POST /api/analyze`. The response includes the submitted URL, score, classification, breakdown, and recommendations. |
| Storage | Browser `localStorage` holds scan history and the theme preference. |
| Interface assets | Lucide icons load from unpkg. Outfit and JetBrains Mono load from Google Fonts. |
| Dependencies | `package.json` declares Express and the run scripts. `package-lock.json` records the dependency versions. |

## Installation and configuration

Use a supported Node.js release with npm. From the project root, run:

```sh
npm ci
npm start
```

Open [http://localhost:3000](http://localhost:3000). The `npm run dev` command starts the same server.

The server reads `PORT` from the environment and defaults to `3000`. To use another port in PowerShell, run:

```powershell
$env:PORT = '8080'
npm start
```

Then open [http://localhost:8080](http://localhost:8080). No database, migrations, external analysis service, or API credentials are required.

## Users and demo

Everyone can access the same dashboard and API. There is no sign-in, role model, or demo account to provision. To demo the app, start it locally and use the built-in quick-scan presets. Use public example URLs without sensitive query parameters or embedded credentials, since the browser retains submitted URLs in its scan history.

## Testing

The project has no automated test script. To check it manually:

1. Start the server and submit `https://example.com`. Expect a score of 0 and a **Safe** label.
2. Submit `http://example.com`. Confirm that the breakdown flags HTTP and the score increases.
3. Submit an empty or invalid URL and confirm that the dashboard rejects it.
4. Run a preset, switch themes, and reload. Confirm the recent scans and theme persist, then clear the history using the dashboard control.

No screenshots are included in the project.

## Limitations

- The score is based on URL structure and static rules. A **Safe** label indicates a low heuristic score. Legitimate URLs can trigger rules, and malicious URLs can score low.
- The backend analyzes the submitted text without visiting the destination, following redirects, inspecting page content, or checking live reputation data. It assumes HTTPS when the input omits a scheme.
- The dashboard and API are unauthenticated, and Express serves static files from the project root. Review the files in that directory before exposing the server publicly.
- Scan history is specific to the browser and site origin. Anyone with access to the same browser profile can see the stored entries.

## Developer

**Crafted by BakarCipher**

LinkedIn: [BakarCipher](https://www.linkedin.com/in/bakarcipher/)

© 2026 All Rights Reserved
