# Changelog

## [0.32.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.32.0...v0.32.1) (2026-12-30)


### Bug Fixes

* **gate:** tell a browser that blocks cookies so, instead of looping ([#370](https://github.com/Serraniel/SweetCaptcha/issues/370)) ([8cae2e4](https://github.com/Serraniel/SweetCaptcha/commit/8cae2e4e93b97a9e2088b8c8d250c86e311e5607)), refs [#369](https://github.com/Serraniel/SweetCaptcha/issues/369)

## [0.32.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.31.0...v0.32.0) (2026-12-30)


### Features

* **gate:** count auth requests with incomplete proxy headers ([#366](https://github.com/Serraniel/SweetCaptcha/issues/366)) ([e3afbed](https://github.com/Serraniel/SweetCaptcha/commit/e3afbedffc1e53fe56cf2bce2fb956b260daf0cc)), refs [#365](https://github.com/Serraniel/SweetCaptcha/issues/365)
* **gate:** link the check page to help and the site's support ([#362](https://github.com/Serraniel/SweetCaptcha/issues/362)) ([b284469](https://github.com/Serraniel/SweetCaptcha/commit/b2844698c9f6415fdd5d45a8f3dabb0332be23c3)), refs [#361](https://github.com/Serraniel/SweetCaptcha/issues/361)


### Bug Fixes

* **admin:** clearer wording for the incomplete proxy headers warning ([#368](https://github.com/Serraniel/SweetCaptcha/issues/368)) ([e7ed66b](https://github.com/Serraniel/SweetCaptcha/commit/e7ed66bc3cc1e7a19e05dc625635f4a71e50a0ad))
* **docs:** nginx example forwards the port, so signed agents pass on any port ([#352](https://github.com/Serraniel/SweetCaptcha/issues/352)) ([ce6329f](https://github.com/Serraniel/SweetCaptcha/commit/ce6329f62050fcb177b0ec780f06052f125f3344)), refs [#351](https://github.com/Serraniel/SweetCaptcha/issues/351)
* **docs:** nginx example sends the check page for a form, not 405 ([#347](https://github.com/Serraniel/SweetCaptcha/issues/347)) ([8e05f40](https://github.com/Serraniel/SweetCaptcha/commit/8e05f409cc90de870ffdd8c020b2d72a9b9fe280)), refs [#346](https://github.com/Serraniel/SweetCaptcha/issues/346)
* **gate:** a proxy that forwards no target gets no path rules ([#358](https://github.com/Serraniel/SweetCaptcha/issues/358)) ([1d4a23d](https://github.com/Serraniel/SweetCaptcha/commit/1d4a23dbe22a040e0fef5e72acbe60ba54b13107)), refs [#357](https://github.com/Serraniel/SweetCaptcha/issues/357)
* **gate:** allow.networks never matches a trusted proxy's address ([#360](https://github.com/Serraniel/SweetCaptcha/issues/360)) ([e3edbd5](https://github.com/Serraniel/SweetCaptcha/commit/e3edbd5dda63f3551ef0c944ca30e524f5c2abd3)), refs [#359](https://github.com/Serraniel/SweetCaptcha/issues/359)


### Documentation

* **gate:** refresh the check page screenshot with the help link ([#363](https://github.com/Serraniel/SweetCaptcha/issues/363)) ([7ca81d9](https://github.com/Serraniel/SweetCaptcha/commit/7ca81d9a55933f4333bdb849b333773a53098f58))
* **gate:** say where support_url shows on the check page ([#364](https://github.com/Serraniel/SweetCaptcha/issues/364)) ([74ba60b](https://github.com/Serraniel/SweetCaptcha/commit/74ba60b1d4367c1138a9b45e9b1427e28ff4be25))
* **threat-model:** misconfigured and spoofed proxy headers ([#367](https://github.com/Serraniel/SweetCaptcha/issues/367)) ([23626de](https://github.com/Serraniel/SweetCaptcha/commit/23626dea686ddd475067074daf71292d48b5952b))

## [0.31.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.30.0...v0.31.0) (2026-12-30)


### Features

* **gate:** ?redirect=absolute for Traefik, and a complete Traefik example ([#344](https://github.com/Serraniel/SweetCaptcha/issues/344)) ([2d777bf](https://github.com/Serraniel/SweetCaptcha/commit/2d777bf30f510fcbbf436b2b94e62e94428a9552))

## [0.30.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.29.1...v0.30.0) (2026-12-29)


### Features

* **a11y:** follow the browser's default font size ([#336](https://github.com/Serraniel/SweetCaptcha/issues/336)) ([d6a2b3b](https://github.com/Serraniel/SweetCaptcha/commit/d6a2b3bb0d7c94364bc8a5cb3083e359f2b29947)), refs [#335](https://github.com/Serraniel/SweetCaptcha/issues/335)
* **a11y:** honour prefers-contrast: more ([#334](https://github.com/Serraniel/SweetCaptcha/issues/334)) ([1b25dc8](https://github.com/Serraniel/SweetCaptcha/commit/1b25dc8e84885a48f1ebefea0814ac3638042963)), refs [#333](https://github.com/Serraniel/SweetCaptcha/issues/333)


### Bug Fixes

* **a11y:** give links on the help and gate pages enough contrast ([#330](https://github.com/Serraniel/SweetCaptcha/issues/330)) ([6f7cd1a](https://github.com/Serraniel/SweetCaptcha/commit/6f7cd1a94a4651e02a8daa7244f27fdb1058d937)), refs [#329](https://github.com/Serraniel/SweetCaptcha/issues/329)

## [0.29.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.29.0...v0.29.1) (2026-12-29)


### Documentation

* **threat-model:** browser hardening of the widget, gate and help pages ([#327](https://github.com/Serraniel/SweetCaptcha/issues/327)) ([c048785](https://github.com/Serraniel/SweetCaptcha/commit/c0487853938d6355a7a77b214c83c69b8a6a8c3a)), refs [#326](https://github.com/Serraniel/SweetCaptcha/issues/326)

## [0.29.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.28.0...v0.29.0) (2026-12-29)


### Features

* **security:** send HSTS on natively terminated TLS ([#324](https://github.com/Serraniel/SweetCaptcha/issues/324)) ([556a467](https://github.com/Serraniel/SweetCaptcha/commit/556a467c089867f048bb13f748e3d364a50c4fd4)), refs [#323](https://github.com/Serraniel/SweetCaptcha/issues/323)

## [0.28.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.27.0...v0.28.0) (2026-12-29)


### Features

* **check:** warn when a gate loads the widget over plain http ([#319](https://github.com/Serraniel/SweetCaptcha/issues/319)) ([747c404](https://github.com/Serraniel/SweetCaptcha/commit/747c404753eb0f8f0c16eb49079c35bb81f846b6)), refs [#318](https://github.com/Serraniel/SweetCaptcha/issues/318)

## [0.27.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.26.0...v0.27.0) (2026-12-29)


### Features

* **security:** send a Permissions-Policy that turns off unused features ([#316](https://github.com/Serraniel/SweetCaptcha/issues/316)) ([ae21834](https://github.com/Serraniel/SweetCaptcha/commit/ae21834712a4215c37e283fc59c1fb8bb6255c5a)), refs [#315](https://github.com/Serraniel/SweetCaptcha/issues/315)

## [0.26.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.25.0...v0.26.0) (2026-12-29)


### Features

* **security:** send Cross-Origin-Opener-Policy: same-origin ([#313](https://github.com/Serraniel/SweetCaptcha/issues/313)) ([f26ac8a](https://github.com/Serraniel/SweetCaptcha/commit/f26ac8adb7f9f76dd69893e16fdfccba7c291859)), refs [#312](https://github.com/Serraniel/SweetCaptcha/issues/312)

## [0.25.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.24.2...v0.25.0) (2026-12-29)


### Features

* **security:** enforce Trusted Types in the widget frame ([#311](https://github.com/Serraniel/SweetCaptcha/issues/311)) ([8b3f9fa](https://github.com/Serraniel/SweetCaptcha/commit/8b3f9face8e3152afc8d12de9af653ce796dffa3)), refs [#310](https://github.com/Serraniel/SweetCaptcha/issues/310)
* **security:** enforce Trusted Types on the gate, help and admin pages ([#308](https://github.com/Serraniel/SweetCaptcha/issues/308)) ([85cd659](https://github.com/Serraniel/SweetCaptcha/commit/85cd6593fa338948a0f030aa4fcd1b7e22e51963)), refs [#307](https://github.com/Serraniel/SweetCaptcha/issues/307)

## [0.24.2](https://github.com/Serraniel/SweetCaptcha/compare/v0.24.1...v0.24.2) (2026-12-29)


### Bug Fixes

* **loader:** work on sites that enforce Trusted Types ([#305](https://github.com/Serraniel/SweetCaptcha/issues/305)) ([5221b87](https://github.com/Serraniel/SweetCaptcha/commit/5221b876c499ce9bee301c47553006a6a308be10)), refs [#304](https://github.com/Serraniel/SweetCaptcha/issues/304)

## [0.24.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.24.0...v0.24.1) (2026-12-29)


### Bug Fixes

* **loader:** keep working on sites with a strict CSP ([#302](https://github.com/Serraniel/SweetCaptcha/issues/302)) ([aa3ca9e](https://github.com/Serraniel/SweetCaptcha/commit/aa3ca9e4f4250d26656578b12730adad446f1ae4)), refs [#301](https://github.com/Serraniel/SweetCaptcha/issues/301)

## [0.24.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.23.1...v0.24.0) (2026-12-29)


### Features

* **security:** allow page styles by hash instead of unsafe-inline ([#299](https://github.com/Serraniel/SweetCaptcha/issues/299)) ([c1df89d](https://github.com/Serraniel/SweetCaptcha/commit/c1df89d5f4f25e820e19658182d9c5cab4843f6d)), refs [#298](https://github.com/Serraniel/SweetCaptcha/issues/298)

## [0.23.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.23.0...v0.23.1) (2026-12-29)


### Documentation

* report-only gates in the checklist and threat model ([#294](https://github.com/Serraniel/SweetCaptcha/issues/294)) ([22447c9](https://github.com/Serraniel/SweetCaptcha/commit/22447c9b921d2c590ebf5694989aa70353c093ba)), refs [#293](https://github.com/Serraniel/SweetCaptcha/issues/293)

## [0.23.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.22.0...v0.23.0) (2026-12-28)


### Features

* **admin:** show report-only gates ([#291](https://github.com/Serraniel/SweetCaptcha/issues/291)) ([96a6d70](https://github.com/Serraniel/SweetCaptcha/commit/96a6d705752155ee71dbbf2c64ae3aca84b7d5e2)), refs [#290](https://github.com/Serraniel/SweetCaptcha/issues/290)

## [0.22.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.21.0...v0.22.0) (2026-12-28)


### Features

* **gate:** report-only mode for safe rollout ([#288](https://github.com/Serraniel/SweetCaptcha/issues/288)) ([83aeb25](https://github.com/Serraniel/SweetCaptcha/commit/83aeb25ab6fc240633776a8a039542863baedcc1)), refs [#287](https://github.com/Serraniel/SweetCaptcha/issues/287)

## [0.21.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.20.0...v0.21.0) (2026-12-28)


### Features

* **admin:** show task families as a table with pass rates ([#285](https://github.com/Serraniel/SweetCaptcha/issues/285)) ([8573275](https://github.com/Serraniel/SweetCaptcha/commit/8573275923766a0ba580f32856179e9ada0dad79)), refs [#284](https://github.com/Serraniel/SweetCaptcha/issues/284)

## [0.20.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.19.0...v0.20.0) (2026-12-28)


### Features

* **admin:** count tasks per family ([#282](https://github.com/Serraniel/SweetCaptcha/issues/282)) ([b26dc70](https://github.com/Serraniel/SweetCaptcha/commit/b26dc708d8d4bb1821ac2795e8591f0218f1d8ef)), refs [#281](https://github.com/Serraniel/SweetCaptcha/issues/281)

## [0.19.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.18.1...v0.19.0) (2026-12-28)


### Features

* **help:** mention More time and the rate-limit message ([#277](https://github.com/Serraniel/SweetCaptcha/issues/277)) ([f56ce40](https://github.com/Serraniel/SweetCaptcha/commit/f56ce4043eb04f26303741b9cde117ba0b74de18)), refs [#276](https://github.com/Serraniel/SweetCaptcha/issues/276)

## [0.18.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.18.0...v0.18.1) (2026-12-28)


### Bug Fixes

* **widget:** explain rate limits, send Retry-After, and fit the text ([#274](https://github.com/Serraniel/SweetCaptcha/issues/274)) ([cacaad7](https://github.com/Serraniel/SweetCaptcha/commit/cacaad71f962a37b8ccbf17fbcc497fa00aa6569)), refs [#273](https://github.com/Serraniel/SweetCaptcha/issues/273)

## [0.18.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.17.0...v0.18.0) (2026-12-28)


### Features

* **widget:** frame title in the widget's language ([#272](https://github.com/Serraniel/SweetCaptcha/issues/272)) ([acf0d27](https://github.com/Serraniel/SweetCaptcha/commit/acf0d2788bdb6c6128853c6b487a315f7c631230)), refs [#271](https://github.com/Serraniel/SweetCaptcha/issues/271)


### Documentation

* **threat-model:** cover task extensions and the gate's form-refused page ([#269](https://github.com/Serraniel/SweetCaptcha/issues/269)) ([01a253c](https://github.com/Serraniel/SweetCaptcha/commit/01a253cfa2f13fb7a8f31fa39e7e8cd3d18aa0cd)), refs [#268](https://github.com/Serraniel/SweetCaptcha/issues/268)

## [0.17.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.16.0...v0.17.0) (2026-12-28)


### Features

* **check:** warn about hostnames that match too much or never match ([#266](https://github.com/Serraniel/SweetCaptcha/issues/266)) ([b47ab49](https://github.com/Serraniel/SweetCaptcha/commit/b47ab490d0e658fc043f5a00040f389eccf454c2)), refs [#265](https://github.com/Serraniel/SweetCaptcha/issues/265)
* **check:** warn when people who cannot do visual tasks have no way through ([#264](https://github.com/Serraniel/SweetCaptcha/issues/264)) ([7de0ced](https://github.com/Serraniel/SweetCaptcha/commit/7de0ced633a398f600986222737361e71f86dd05)), refs [#263](https://github.com/Serraniel/SweetCaptcha/issues/263)

## [0.16.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.15.0...v0.16.0) (2026-12-28)


### Features

* **check:** warn about sites with test_mode ([#261](https://github.com/Serraniel/SweetCaptcha/issues/261)) ([8c2ab61](https://github.com/Serraniel/SweetCaptcha/commit/8c2ab61b1badf1cf0c37d4b090a804bd6646e715)), refs [#260](https://github.com/Serraniel/SweetCaptcha/issues/260)


### Bug Fixes

* clear the code-scanning redirect-check and lab stack-trace alerts ([#259](https://github.com/Serraniel/SweetCaptcha/issues/259)) ([631439e](https://github.com/Serraniel/SweetCaptcha/commit/631439e47e49d35cf184fb3449e118cc1fa3b27a)), refs [#258](https://github.com/Serraniel/SweetCaptcha/issues/258)

## [0.15.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.14.0...v0.15.0) (2026-12-28)


### Features

* **gate:** explain a form that was refused because the pass expired ([#256](https://github.com/Serraniel/SweetCaptcha/issues/256)) ([fe5e8ae](https://github.com/Serraniel/SweetCaptcha/commit/fe5e8ae7decfec94f2ab66463148a300cee0598b)), refs [#255](https://github.com/Serraniel/SweetCaptcha/issues/255)

## [0.14.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.13.1...v0.14.0) (2026-12-28)


### Features

* **widget:** warn before a task expires and offer more time ([#253](https://github.com/Serraniel/SweetCaptcha/issues/253)) ([ecd3993](https://github.com/Serraniel/SweetCaptcha/commit/ecd39934388d55495a859171bd40545493ce70f7))

## [0.13.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.13.0...v0.13.1) (2026-12-28)


### Documentation

* simpler README and operations guide, current screenshots ([#250](https://github.com/Serraniel/SweetCaptcha/issues/250)) ([59aeaff](https://github.com/Serraniel/SweetCaptcha/commit/59aeaff3782a71886aa620f41b24caa15973c8f2)), refs [#249](https://github.com/Serraniel/SweetCaptcha/issues/249)

## [0.13.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.12.0...v0.13.0) (2026-12-28)


### Features

* **widget:** say why the checkbox came back after a token expired ([#247](https://github.com/Serraniel/SweetCaptcha/issues/247)) ([7f222b7](https://github.com/Serraniel/SweetCaptcha/commit/7f222b739f4bc352b3e0c36c8fb2f3e72fc47529)), refs [#246](https://github.com/Serraniel/SweetCaptcha/issues/246)

## [0.12.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.11.1...v0.12.0) (2026-12-28)


### Features

* **check:** warn about broad trusted_proxies, score_only and unbound gate passes ([#244](https://github.com/Serraniel/SweetCaptcha/issues/244)) ([829069c](https://github.com/Serraniel/SweetCaptcha/commit/829069ca2226ec334fce50b6d17ba4f4ad5bee88)), refs [#243](https://github.com/Serraniel/SweetCaptcha/issues/243)

## [0.11.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.11.0...v0.11.1) (2026-12-28)


### Bug Fixes

* **admin:** dark-mode contrast, empty states and table headers ([#239](https://github.com/Serraniel/SweetCaptcha/issues/239)) ([e207a9b](https://github.com/Serraniel/SweetCaptcha/commit/e207a9bd239a46b797eb01efe78635c1fca585d3)), refs [#238](https://github.com/Serraniel/SweetCaptcha/issues/238)

## [0.11.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.10.6...v0.11.0) (2026-12-28)


### Features

* sweetcaptcha check validates a configuration and warns about risky settings ([#234](https://github.com/Serraniel/SweetCaptcha/issues/234)) ([b07b87e](https://github.com/Serraniel/SweetCaptcha/commit/b07b87e9eb7a66b2d81e59d94d436fb9f78238ac)), refs [#233](https://github.com/Serraniel/SweetCaptcha/issues/233)

## [0.10.6](https://github.com/Serraniel/SweetCaptcha/compare/v0.10.5...v0.10.6) (2026-12-28)


### Documentation

* record the admin CSP and secret-in-URL changes in the threat model ([#231](https://github.com/Serraniel/SweetCaptcha/issues/231)) ([5b20f68](https://github.com/Serraniel/SweetCaptcha/commit/5b20f685cdcec8a9250e8c8a6605e2248f22b4b5)), refs [#230](https://github.com/Serraniel/SweetCaptcha/issues/230)

## [0.10.5](https://github.com/Serraniel/SweetCaptcha/compare/v0.10.4...v0.10.5) (2026-12-28)


### Security

* warn when a site secret is sent in the siteverify URL ([#228](https://github.com/Serraniel/SweetCaptcha/issues/228)) ([001dc42](https://github.com/Serraniel/SweetCaptcha/commit/001dc42fa4e7aad8ea0fa392fb9057a8003c6683)), refs [#227](https://github.com/Serraniel/SweetCaptcha/issues/227)

## [0.10.4](https://github.com/Serraniel/SweetCaptcha/compare/v0.10.3...v0.10.4) (2026-12-28)


### Security

* allow only the admin page's own script by hash ([#225](https://github.com/Serraniel/SweetCaptcha/issues/225)) ([beeb0e5](https://github.com/Serraniel/SweetCaptcha/commit/beeb0e55a53c23159e57d41e5632c9e7aa0ede2e)), refs [#224](https://github.com/Serraniel/SweetCaptcha/issues/224)

## [0.10.3](https://github.com/Serraniel/SweetCaptcha/compare/v0.10.2...v0.10.3) (2026-12-28)


### Bug Fixes

* make the language menus at least 24 px tall ([#222](https://github.com/Serraniel/SweetCaptcha/issues/222)) ([9b8da63](https://github.com/Serraniel/SweetCaptcha/commit/9b8da633ca838fc26b07db739da927c2e148eb9b)), refs [#221](https://github.com/Serraniel/SweetCaptcha/issues/221)

## [0.10.2](https://github.com/Serraniel/SweetCaptcha/compare/v0.10.1...v0.10.2) (2026-12-28)


### Bug Fixes

* keep selections and buttons visible in forced colours ([#219](https://github.com/Serraniel/SweetCaptcha/issues/219)) ([fbef4fd](https://github.com/Serraniel/SweetCaptcha/commit/fbef4fdfd1790a59e36af90ffeb73b7813fc2b63)), refs [#217](https://github.com/Serraniel/SweetCaptcha/issues/217) [#218](https://github.com/Serraniel/SweetCaptcha/issues/218)

## [0.10.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.10.0...v0.10.1) (2026-12-28)


### Bug Fixes

* **widget:** shrink to narrow containers instead of scrolling sideways ([#213](https://github.com/Serraniel/SweetCaptcha/issues/213)) ([6a784d3](https://github.com/Serraniel/SweetCaptcha/commit/6a784d33255db89d4547b3fcf52184d6f05c354e)), refs [#212](https://github.com/Serraniel/SweetCaptcha/issues/212)

## [0.10.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.9.0...v0.10.0) (2026-12-28)


### Features

* **widget:** rotate slider announces its angle ([#211](https://github.com/Serraniel/SweetCaptcha/issues/211)) ([92afb0d](https://github.com/Serraniel/SweetCaptcha/commit/92afb0daac07d9e82a9b54ae56603e880300e5a8))


### Bug Fixes

* **widget:** keep the rotate slider left to right in RTL languages ([#209](https://github.com/Serraniel/SweetCaptcha/issues/209)) ([efdce5c](https://github.com/Serraniel/SweetCaptcha/commit/efdce5c2534b9949004726b6c101d8fe3a6cac48)), refs [#207](https://github.com/Serraniel/SweetCaptcha/issues/207)


### Documentation

* keep static files out of the gate check safely ([#206](https://github.com/Serraniel/SweetCaptcha/issues/206)) ([d88973a](https://github.com/Serraniel/SweetCaptcha/commit/d88973a87e71fba683ed2345ab5cc31124a97fb4)), refs [#205](https://github.com/Serraniel/SweetCaptcha/issues/205)

## [0.9.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.8.0...v0.9.0) (2026-12-28)


### Features

* explain a repeated gate check after pass_per_minute ([#199](https://github.com/Serraniel/SweetCaptcha/issues/199)) ([3674575](https://github.com/Serraniel/SweetCaptcha/commit/367457506e9adae8c507a25677df8fd87c1ead43)), refs [#198](https://github.com/Serraniel/SweetCaptcha/issues/198)


### Bug Fixes

* keep the chosen language on a failed gate check ([#202](https://github.com/Serraniel/SweetCaptcha/issues/202)) ([4c6cccb](https://github.com/Serraniel/SweetCaptcha/commit/4c6cccb1fcb7d0396d71a93affea20e5e7b0dd02)), refs [#201](https://github.com/Serraniel/SweetCaptcha/issues/201)

## [0.8.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.7.0...v0.8.0) (2026-12-28)


### Features

* optional per-pass request cap for gates ([#194](https://github.com/Serraniel/SweetCaptcha/issues/194)) ([990784d](https://github.com/Serraniel/SweetCaptcha/commit/990784de14297c822bdff5adaf7ad9d7ddba19a3)), refs [#193](https://github.com/Serraniel/SweetCaptcha/issues/193)

## [0.7.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.6.2...v0.7.0) (2026-12-28)


### Features

* count signed agents by name on the admin page ([#189](https://github.com/Serraniel/SweetCaptcha/issues/189)) ([274ce5a](https://github.com/Serraniel/SweetCaptcha/commit/274ce5a62585ca42ede612e97a7ea162258a014a)), refs [#188](https://github.com/Serraniel/SweetCaptcha/issues/188)
* let signed agents require a nonce or a shorter signature window ([#192](https://github.com/Serraniel/SweetCaptcha/issues/192)) ([06b35ea](https://github.com/Serraniel/SweetCaptcha/commit/06b35ea4fba6d5c1124c65af253d1ed4b29f13fd)), refs [#190](https://github.com/Serraniel/SweetCaptcha/issues/190)

## [0.6.2](https://github.com/Serraniel/SweetCaptcha/compare/v0.6.1...v0.6.2) (2026-12-28)


### Security

* read every forwarded header line, and refuse conflicting ones ([#186](https://github.com/Serraniel/SweetCaptcha/issues/186)) ([f798443](https://github.com/Serraniel/SweetCaptcha/commit/f79844396604da020a537ca9dbc60c36e2833ad7)), refs [#185](https://github.com/Serraniel/SweetCaptcha/issues/185)

## [0.6.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.6.0...v0.6.1) (2026-12-28)


### Security

* refuse encoded %, # and ? in gate path rules ([#183](https://github.com/Serraniel/SweetCaptcha/issues/183)) ([67ddcfe](https://github.com/Serraniel/SweetCaptcha/commit/67ddcfeac6a54494558c7701134be0797f13f7f2)), refs [#182](https://github.com/Serraniel/SweetCaptcha/issues/182)

## [0.6.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.5.0...v0.6.0) (2026-12-28)


### Features

* add an agent-keys command that reads a key directory ([#176](https://github.com/Serraniel/SweetCaptcha/issues/176)) ([f397f78](https://github.com/Serraniel/SweetCaptcha/commit/f397f78ba8231e9f2a3587b9d411dd3250c68726)), refs [#175](https://github.com/Serraniel/SweetCaptcha/issues/175)
* translate the help and gate pages into the widget's languages ([#180](https://github.com/Serraniel/SweetCaptcha/issues/180)) ([5e45846](https://github.com/Serraniel/SweetCaptcha/commit/5e458465b5c949db37bf143479497ed55394b17a))


### Documentation

* say why scroll jumps stay observed only ([#174](https://github.com/Serraniel/SweetCaptcha/issues/174)) ([04a9de3](https://github.com/Serraniel/SweetCaptcha/commit/04a9de3932abee9a724840d5b7b5224a2df43c1d)), refs [#118](https://github.com/Serraniel/SweetCaptcha/issues/118)

## [0.5.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.4.0...v0.5.0) (2026-12-27)


### Features

* add a Node verification helper package ([#166](https://github.com/Serraniel/SweetCaptcha/issues/166)) ([5ca3325](https://github.com/Serraniel/SweetCaptcha/commit/5ca3325fd50e8c09cfa0ac2ba8062539f2bfe7f7))
* add a React component package ([#168](https://github.com/Serraniel/SweetCaptcha/issues/168)) ([42bc3b5](https://github.com/Serraniel/SweetCaptcha/commit/42bc3b5e76713d6844c322bb82eb071e8f5c5a33))
* add a typed browser loader package ([#167](https://github.com/Serraniel/SweetCaptcha/issues/167)) ([5be5bc3](https://github.com/Serraniel/SweetCaptcha/commit/5be5bc3a2a6038fc0f3f7e1ee52dc2f85a18e055))
* add a Vue component package ([#169](https://github.com/Serraniel/SweetCaptcha/issues/169)) ([1a00fd1](https://github.com/Serraniel/SweetCaptcha/commit/1a00fd15f52dc73b6703c351ec6fd6c153dea617)), refs [#70](https://github.com/Serraniel/SweetCaptcha/issues/70)

## [0.4.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.3.0...v0.4.0) (2026-12-27)


### Features

* cap requests per signed agent ([#156](https://github.com/Serraniel/SweetCaptcha/issues/156)) ([023be27](https://github.com/Serraniel/SweetCaptcha/commit/023be275dbdbd65bc6b4ad01012c73de7e742de4)), refs [#155](https://github.com/Serraniel/SweetCaptcha/issues/155)
* let operators revoke a gate's passes ([#161](https://github.com/Serraniel/SweetCaptcha/issues/161)) ([cb3b1a4](https://github.com/Serraniel/SweetCaptcha/commit/cb3b1a487c0d8ad559b051abb7b2c2d7914f045c)), refs [#160](https://github.com/Serraniel/SweetCaptcha/issues/160)


### Bug Fixes

* show task-answer counters on the admin page ([#159](https://github.com/Serraniel/SweetCaptcha/issues/159)) ([812723a](https://github.com/Serraniel/SweetCaptcha/commit/812723a05f20f62278fe642613a52eb43f4616c0)), refs [#158](https://github.com/Serraniel/SweetCaptcha/issues/158)


### Documentation

* bring the threat model up to date ([#165](https://github.com/Serraniel/SweetCaptcha/issues/165)) ([b34f5fb](https://github.com/Serraniel/SweetCaptcha/commit/b34f5fb627b2b44e0109cb2c1881dd616ec463db))
* note that the lab cannot test input to hidden tabs ([#157](https://github.com/Serraniel/SweetCaptcha/issues/157)) ([dcaccd3](https://github.com/Serraniel/SweetCaptcha/commit/dcaccd3591ecb498a9a49bad422305d47135014c)), refs [#120](https://github.com/Serraniel/SweetCaptcha/issues/120)

## [0.3.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.2.0...v0.3.0) (2026-12-27)


### Features

* check how task answers were given, not only what they are ([#140](https://github.com/Serraniel/SweetCaptcha/issues/140)) ([3c549c8](https://github.com/Serraniel/SweetCaptcha/commit/3c549c8a9ae67c850d9e4b89bb81dff8481ad392)), refs [#123](https://github.com/Serraniel/SweetCaptcha/issues/123)
* count verifications per account in siteverify ([#150](https://github.com/Serraniel/SweetCaptcha/issues/150)) ([aa75f8f](https://github.com/Serraniel/SweetCaptcha/commit/aa75f8f61b4eb985691ae7402f7cdff7942d291d)), refs [#145](https://github.com/Serraniel/SweetCaptcha/issues/145)
* let signed agents through the widget, reported as agents ([#143](https://github.com/Serraniel/SweetCaptcha/issues/143)) ([28bfe6e](https://github.com/Serraniel/SweetCaptcha/commit/28bfe6ef8e31318f2d1e9e9118eeba9cec757ec3)), refs [#117](https://github.com/Serraniel/SweetCaptcha/issues/117)


### Documentation

* add a use-case guide ([#146](https://github.com/Serraniel/SweetCaptcha/issues/146)) ([388e610](https://github.com/Serraniel/SweetCaptcha/commit/388e61081711f6de4d3dc4fa98d89197bba781de)), refs [#126](https://github.com/Serraniel/SweetCaptcha/issues/126)
* research note on Privacy Pass and Private Access Tokens ([#147](https://github.com/Serraniel/SweetCaptcha/issues/147)) ([f25393e](https://github.com/Serraniel/SweetCaptcha/commit/f25393e4e043812a5a9bcb0cf53af0fed78806f3)), refs [#125](https://github.com/Serraniel/SweetCaptcha/issues/125)

## [0.2.0](https://github.com/Serraniel/SweetCaptcha/compare/v0.1.7...v0.2.0) (2026-12-27)


### Features

* allow paths, networks and machine tokens through a gate ([#129](https://github.com/Serraniel/SweetCaptcha/issues/129)) ([2fa3c4f](https://github.com/Serraniel/SweetCaptcha/commit/2fa3c4f713792f47d054774631ef6a3905b23a80)), refs [#115](https://github.com/Serraniel/SweetCaptcha/issues/115)
* let signed agents through a gate with HTTP Message Signatures ([#133](https://github.com/Serraniel/SweetCaptcha/issues/133)) ([dc4935a](https://github.com/Serraniel/SweetCaptcha/commit/dc4935a08def03be06f549fc06bce57123b6dba8)), refs [#117](https://github.com/Serraniel/SweetCaptcha/issues/117)
* let verified search engine crawlers through a gate ([#131](https://github.com/Serraniel/SweetCaptcha/issues/131)) ([f031121](https://github.com/Serraniel/SweetCaptcha/commit/f03112179bb91cf0043ab2413f6b30f6e5909ba5)), refs [#116](https://github.com/Serraniel/SweetCaptcha/issues/116)
* let visitors choose the widget language ([#134](https://github.com/Serraniel/SweetCaptcha/issues/134)) ([39f467d](https://github.com/Serraniel/SweetCaptcha/commit/39f467dda413792d5553fb16da305fe7f747e945)), refs [#127](https://github.com/Serraniel/SweetCaptcha/issues/127)
* protect whole sites with a gate behind the reverse proxy ([#128](https://github.com/Serraniel/SweetCaptcha/issues/128)) ([7972465](https://github.com/Serraniel/SweetCaptcha/commit/7972465b70fc478f936cdb7a9bd62999c30e0fa0))
* score hidden-tab input, Chrome builds without H.264 and testing builds ([#132](https://github.com/Serraniel/SweetCaptcha/issues/132)) ([68e326e](https://github.com/Serraniel/SweetCaptcha/commit/68e326ed4c103c2fad79935e7bb340a375a27e0a)), refs [#119](https://github.com/Serraniel/SweetCaptcha/issues/119) [#118](https://github.com/Serraniel/SweetCaptcha/issues/118)

## [0.1.7](https://github.com/Serraniel/SweetCaptcha/compare/v0.1.6...v0.1.7) (2026-12-27)


### Bug Fixes

* **deps:** Bump golang ([#110](https://github.com/Serraniel/SweetCaptcha/issues/110)) ([a656ecf](https://github.com/Serraniel/SweetCaptcha/commit/a656ecfb67ee3f61b048dc0e0fd4143920968c49))

## [0.1.6](https://github.com/Serraniel/SweetCaptcha/compare/v0.1.5...v0.1.6) (2026-12-20)


### Bug Fixes

* **deps:** Bump golang.org/x/crypto ([#106](https://github.com/Serraniel/SweetCaptcha/issues/106)) ([267efb1](https://github.com/Serraniel/SweetCaptcha/commit/267efb18e236fed570690821cbf272c568789ba0))
* **deps:** Bump node ([#105](https://github.com/Serraniel/SweetCaptcha/issues/105)) ([1e714b9](https://github.com/Serraniel/SweetCaptcha/commit/1e714b9a9cf437b4f004138b16ba5146ce6fe542))

## [0.1.5](https://github.com/Serraniel/SweetCaptcha/compare/v0.1.4...v0.1.5) (2026-12-13)


### Bug Fixes

* **deps:** Bump golang.org/x/crypto ([#100](https://github.com/Serraniel/SweetCaptcha/issues/100)) ([cfed28b](https://github.com/Serraniel/SweetCaptcha/commit/cfed28b60f0ce09100b9a306ac66d2b9201267dc))
* **deps:** Bump valkey/valkey ([#101](https://github.com/Serraniel/SweetCaptcha/issues/101)) ([4ff76b5](https://github.com/Serraniel/SweetCaptcha/commit/4ff76b56fa51a413a04d7c2cca3d24507e7e2d9c))

## [0.1.4](https://github.com/Serraniel/SweetCaptcha/compare/v0.1.3...v0.1.4) (2026-12-06)


### Bug Fixes

* **deps:** Bump github.com/redis/go-redis/v9 ([#93](https://github.com/Serraniel/SweetCaptcha/issues/93)) ([2a7a1a3](https://github.com/Serraniel/SweetCaptcha/commit/2a7a1a324c0264d4dc7661d31a772596714e9eb3))
* **deps:** Bump github.com/redis/go-redis/v9 ([#95](https://github.com/Serraniel/SweetCaptcha/issues/95)) ([fef90ff](https://github.com/Serraniel/SweetCaptcha/commit/fef90ff477f6a4405e14050405f2481fb6e340dd))
* raise the weight of a Chromium claim without TLS GREASE ([#88](https://github.com/Serraniel/SweetCaptcha/issues/88)) ([b9bab9c](https://github.com/Serraniel/SweetCaptcha/commit/b9bab9c33cf8e6a4951b99cc318ed81ad404bf40)), closes [#87](https://github.com/Serraniel/SweetCaptcha/issues/87)

## [0.1.3](https://github.com/Serraniel/SweetCaptcha/compare/v0.1.2...v0.1.3) (2026-11-25)


### Bug Fixes

* **deps:** Bump the docker-images group with 2 updates ([#82](https://github.com/Serraniel/SweetCaptcha/issues/82)) ([2b9f48d](https://github.com/Serraniel/SweetCaptcha/commit/2b9f48da91de7e3d8885d27278ccd5f461b478f7))

## [0.1.2](https://github.com/Serraniel/SweetCaptcha/compare/v0.1.1...v0.1.2) (2026-11-18)


### Bug Fixes

* **deps:** Bump golang ([#79](https://github.com/Serraniel/SweetCaptcha/issues/79)) ([779ac5c](https://github.com/Serraniel/SweetCaptcha/commit/779ac5cb3c6fa5cbea06719c56f0a60148b576ce))
* **deps:** Bump golang.org/x/crypto ([#78](https://github.com/Serraniel/SweetCaptcha/issues/78)) ([c3b21de](https://github.com/Serraniel/SweetCaptcha/commit/c3b21de659296dc4c9eec4dab29f0dddfce531e8))

## [0.1.1](https://github.com/Serraniel/SweetCaptcha/compare/v0.1.0-beta.1...v0.1.1) (2026-11-08)


### Bug Fixes

* render the demo pages with html/template ([#66](https://github.com/Serraniel/SweetCaptcha/issues/66)) ([38b36b3](https://github.com/Serraniel/SweetCaptcha/commit/38b36b39dbeed6cf1923bc1f4d87784d7b3389c1)), closes [#65](https://github.com/Serraniel/SweetCaptcha/issues/65)


### Documentation

* fold the deleted 0.1.0 entry into the beta changelog ([#69](https://github.com/Serraniel/SweetCaptcha/issues/69)) ([2efe14f](https://github.com/Serraniel/SweetCaptcha/commit/2efe14f5dd73fba66a52c7e7b2120e838633a5e7)), closes [#68](https://github.com/Serraniel/SweetCaptcha/issues/68)

## 0.1.0-beta.1 (2026-11-08)

The first public release.

### Features

* add a help page for blocked visitors and a compatibility matrix ([#53](https://github.com/Serraniel/SweetCaptcha/issues/53)) ([a85bd87](https://github.com/Serraniel/SweetCaptcha/commit/a85bd87d38011e0286bb42dad05879db0a97a5a3)), closes [#43](https://github.com/Serraniel/SweetCaptcha/issues/43)
* add a hidden trap link for scrapers that follow every link ([#56](https://github.com/Serraniel/SweetCaptcha/issues/56)) ([279fce2](https://github.com/Serraniel/SweetCaptcha/commit/279fce26b66fe426d9f6282b4849d76ceec4b849)), closes [#46](https://github.com/Serraniel/SweetCaptcha/issues/46)
* add an optional Prometheus metrics endpoint ([#55](https://github.com/Serraniel/SweetCaptcha/issues/55)) ([44c87b4](https://github.com/Serraniel/SweetCaptcha/commit/44c87b4e1b279a3a01bb869fbbb011dba0fd3377)), closes [#44](https://github.com/Serraniel/SweetCaptcha/issues/44)
* add per-site rules that adjust scoring or force an outcome ([#50](https://github.com/Serraniel/SweetCaptcha/issues/50)) ([2a54b16](https://github.com/Serraniel/SweetCaptcha/commit/2a54b1652e10f49579f89e10e98b95058d82d09a))
* benchmark proof of work and retry memory failures with one worker ([#52](https://github.com/Serraniel/SweetCaptcha/issues/52)) ([b4faaac](https://github.com/Serraniel/SweetCaptcha/commit/b4faaacd89a64b6be69ee4998dc578e20c1f0331)), closes [#42](https://github.com/Serraniel/SweetCaptcha/issues/42)
* link the site's privacy notice and imprint from the widget ([#54](https://github.com/Serraniel/SweetCaptcha/issues/54)) ([95c32f4](https://github.com/Serraniel/SweetCaptcha/commit/95c32f415bea137f2b66094c21709231135666a7)), closes [#45](https://github.com/Serraniel/SweetCaptcha/issues/45)
* play the motion task automatically ([#58](https://github.com/Serraniel/SweetCaptcha/issues/58)) ([ff80e23](https://github.com/Serraniel/SweetCaptcha/commit/ff80e234adb3d0cf7a8e1bcab3ae8571eae68bca)), closes [#57](https://github.com/Serraniel/SweetCaptcha/issues/57)
* remember hard failures per network for 30 minutes ([#51](https://github.com/Serraniel/SweetCaptcha/issues/51)) ([f77213b](https://github.com/Serraniel/SweetCaptcha/commit/f77213ba5bc71762460091e04f2823afeb67bb3c)), closes [#40](https://github.com/Serraniel/SweetCaptcha/issues/40)
* add a threat model and close the bypass routes it found ([#30](https://github.com/Serraniel/SweetCaptcha/issues/30)) ([18b2be7](https://github.com/Serraniel/SweetCaptcha/commit/18b2be7025f2f7171d2444e41b87e2d41ea274b7))
* add an adversarial lab with maintained evasion tools ([#32](https://github.com/Serraniel/SweetCaptcha/issues/32)) ([0ab1720](https://github.com/Serraniel/SweetCaptcha/commit/0ab17202c3cbd7aeee857fbd41410b60e29a83f0)), closes [#16](https://github.com/Serraniel/SweetCaptcha/issues/16)
* add motion and stacking-order tasks aimed at AI weaknesses ([#25](https://github.com/Serraniel/SweetCaptcha/issues/25)) ([ac8b65c](https://github.com/Serraniel/SweetCaptcha/commit/ac8b65c57c40e888cea7cb35a39f973761b785fb)), closes [#24](https://github.com/Serraniel/SweetCaptcha/issues/24)
* balance proof-of-work difficulty to measured targets ([#22](https://github.com/Serraniel/SweetCaptcha/issues/22)) ([e43c783](https://github.com/Serraniel/SweetCaptcha/commit/e43c783cfcab512a24eb72f8e6eda4e23df0886f))
* self-hosted CAPTCHA with server-side bot detection ([ea3bc42](https://github.com/Serraniel/SweetCaptcha/commit/ea3bc42acc3f08da196d82af404440e7ef7f0a52))
* translate the widget into 21 languages ([#23](https://github.com/Serraniel/SweetCaptcha/issues/23)) ([dae870a](https://github.com/Serraniel/SweetCaptcha/commit/dae870aa4f17f32aeb199a6ca8c9543c936cdd28)), closes [#13](https://github.com/Serraniel/SweetCaptcha/issues/13)

### Bug Fixes

* keep dual-stack visitors from failing token binding ([#47](https://github.com/Serraniel/SweetCaptcha/issues/47)) ([2324bd1](https://github.com/Serraniel/SweetCaptcha/commit/2324bd1f7fb72ea6fd5f7e4f5b7e0d034775aa46)), closes [#38](https://github.com/Serraniel/SweetCaptcha/issues/38)
* launch Puppeteer without the sandbox in the adversarial lab ([#34](https://github.com/Serraniel/SweetCaptcha/issues/34)) ([18fb9d8](https://github.com/Serraniel/SweetCaptcha/commit/18fb9d8dd93a55f28256ccfa1a12f2a75ed43d0e)), closes [#33](https://github.com/Serraniel/SweetCaptcha/issues/33)
* remove the console-serialization check after a control experiment ([#37](https://github.com/Serraniel/SweetCaptcha/issues/37)) ([9c1e4bd](https://github.com/Serraniel/SweetCaptcha/commit/9c1e4bd4df8370c198e97fdcede2aaf80c11c1ad)), closes [#31](https://github.com/Serraniel/SweetCaptcha/issues/31)
* restrict IP data files to the service user ([451a5f5](https://github.com/Serraniel/SweetCaptcha/commit/451a5f551b753b3c252b4fdf29c7433ed24d4139))
* rework widget verification, task popup and puzzles ([#12](https://github.com/Serraniel/SweetCaptcha/issues/12)) ([b9a8ca4](https://github.com/Serraniel/SweetCaptcha/commit/b9a8ca4036c9e2f88267ae4534a7704455c19155))
* tighten IP data file permissions and resolve lint findings ([a6d4a2a](https://github.com/Serraniel/SweetCaptcha/commit/a6d4a2aad7fc1202b5ed27bd7f46e865237cf698))

### Documentation

* state the beta status and open gaps in the README ([#59](https://github.com/Serraniel/SweetCaptcha/issues/59)) ([c9264d1](https://github.com/Serraniel/SweetCaptcha/commit/c9264d1138bce58d750251c6986307416b4bf4f2))
* add a demo GIF of automatic verification to the README ([#20](https://github.com/Serraniel/SweetCaptcha/issues/20)) ([9f6e0ad](https://github.com/Serraniel/SweetCaptcha/commit/9f6e0ad4c01ecf0fa7bc16a60928532b3cb8439e)), closes [#14](https://github.com/Serraniel/SweetCaptcha/issues/14)
