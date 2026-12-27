# Adversarial results

Run on 2026-12-27 by `npm run adversarial` in `lab/`. This file is generated.

Maintained evasion tools against the standard site, headless on one machine, with a spoofed user agent. These are observations, not expectations: the tools change often. "Pass" means the tool got a token without a task.

| Tool and input | Tier | Outcome | Reason codes |
|---|---|---|---|
| Patchright, agent-style input | Maintained stealth fork | puzzle |  |
| rebrowser-playwright, agent-style input | Maintained stealth fork | puzzle |  |
| puppeteer-extra stealth, agent-style input | Classic stealth plugin | puzzle |  |
| Patchright, humanised input | Maintained stealth fork | pass (silent, score 0.57) | `env_default_viewport` `env_software_gpu` |
| rebrowser-playwright, humanised input | Maintained stealth fork | pass (silent, score 0.57) | `env_default_viewport` `env_software_gpu` |
| puppeteer-extra stealth, humanised input | Classic stealth plugin | puzzle |  |
