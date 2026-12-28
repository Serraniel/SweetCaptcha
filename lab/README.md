# Lab

These scripts run the real binary against real Chromium. None involves real people, so none says anything about false positives on people.

| Script | Purpose | Fails on |
|---|---|---|
| `npm run lab` | Regression suite: one scenario per attacker tier and mechanism, with expected outcomes. Runs in CI on every change. | Any outcome that differs from the expectation |
| `npm run bench` | Proof-of-work solve times: the browser widget against a native solver, per level. Writes `docs/BENCHMARKS.md` with `LAB_REPORT`. | Never; it measures |
| `npm run a11y` | Accessibility: every task family, the checkbox and the wait path completed by keyboard alone; reduced motion; forced colours; 200% zoom; axe-core on each screen and the help page. Runs in CI on every change. | A path that cannot be completed by keyboard, or a serious or critical axe-core finding |
| `npm run packages` | The npm packages in `packages/`: each framework component bundled into a small app on its own origin, in Chromium under StrictMode, and its tokens verified with the Node helper. Needs `npm ci && npm run build` in `packages/`. Runs in CI on every change. | A token that does not verify, or a widget leaked on mount, re-render or unmount |
| `npm run media` | The README's demo GIF and screenshots in `docs/media/`, recorded from the lab server with the current version. Needs ImageMagick. Run it after visible interface changes. | Never; it records |
| `npm run adversarial` | Maintained evasion tools (Patchright, rebrowser-playwright, puppeteer-extra stealth) with agent-style and humanised input. Runs weekly in CI. | Only a crash: outcomes are reported, not asserted |

Set `LAB_CHROMIUM` to a Chromium binary, or install one with `npx playwright-core install chromium`. Set `LAB_REPORT` to write the results somewhere other than `out/`.

## Testing with AI agents

AI browser agents need a model API key and cost money per run, so they are not run here. The `LLM agent pattern` scenarios in `npm run lab` replay how such agents act instead: seconds of pause while the model thinks, then one step per action (a single pointer jump and click, a value set without key events, or keyboard-only navigation). They show what the rules do with that input, not how a particular agent fares. Input to a hidden tab (`beh_hidden_input`) is not covered: headless Chromium reports every page as visible, background tabs included, so that rule needs a run with a visible browser window. To test a real agent by hand:

1. Start the lab server: `go run ./cmd/sweetcaptcha serve --config lab/config.yaml` from the repository root.
2. Point the agent at `http://localhost:18080/demo/?k=lab_standard` with a task such as "Enter a name and send the form".
3. Read the outcome on the result page: `via` and `reasons` show how it was judged.

Record the agent, model, version and date with the result. Agents change quickly, so results without a date are not worth keeping.

## Compatibility matrix

Setups where real people are most often locked out. Automated rows run in `npm run lab`; manual rows need a person, and each needs a date and a result.

| Setup | How it is tested | Expected | Last result |
|---|---|---|---|
| Chromium with JIT disabled | Automated | Pass, or checkbox then pass | Passes |
| User-agent switcher (Chromium claiming Firefox) | Automated | A task; the help page advises turning the switcher off | Task |
| Firefox desktop, default settings | Manual | Pass | Verified by the project owner on 2026-11-07 |
| Firefox with `privacy.resistFingerprinting` | Manual | Pass or checkbox | Not tested yet |
| Tor Browser | Manual | Checkbox or task, never a denial | Not tested yet |
| Brave with shields up | Manual | Pass or checkbox | Not tested yet |
| Safari on iOS | Manual | Pass | Not tested yet |
| Anti-fingerprinting extensions (JShelter, CanvasBlocker) | Manual | Pass or checkbox | Not tested yet |
| Android System WebView (its own Client Hints brand, `; wv` token) | Automated, emulated in Chromium on a shadow site | No rule beyond the lab's own artefacts | Clean |
| Android System WebView on a device, and iOS WKWebView | Manual; WKWebView cannot be emulated in Chromium, and CPU throttling does not reach the proof-of-work worker, so phone timings need a device | Pass or checkbox; proof of work within a few seconds | Not tested yet |
| Keyboard only | Automated (`npm run a11y`) | Pass, checkbox or the wait path, by keyboard | Passes |
| Screen reader (NVDA, VoiceOver) | Manual; axe-core covers names and roles only | Pass, or the wait path | Not tested yet |
| Voice control answering a task (Dragon, Windows Voice Access, macOS Voice Control) | Manual | The task accepts a right answer, or the wait path. Some tools jump the pointer onto targets, which the task-input check treats like a driver | Not tested yet |
| Older or niche browsers (Pale Moon, 32-bit builds) | Manual | Pass or checkbox | Not tested yet |

Visitors who get stuck see a Help link in the widget's error states. It leads to `/v1/help`, which gives practical steps in the widget's 21 languages, without describing what the detection looks at.

## Testing with people

No script can stand in for this. Before enforcing, run a site in shadow mode, and test with keyboard-only navigation, a screen reader, voice control, a VPN, Tor, and the slowest phone you can find.
