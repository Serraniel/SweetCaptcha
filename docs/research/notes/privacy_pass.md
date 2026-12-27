# Privacy Pass and Private Access Tokens

Researched on 2026-12-27 from public sources, for issue #125. The question: can a self-hosted SweetCaptcha accept anonymous tokens from a public issuer, so that visitors whose devices can get one (Private Access Tokens on Apple devices) skip tasks?

## How it works

Privacy Pass is RFC 9576 (architecture), RFC 9577 (the `PrivateToken` HTTP authentication scheme) and RFC 9578 (issuance). An origin answers a request with `401` and `WWW-Authenticate: PrivateToken challenge=<TokenChallenge>, token-key=<issuer public key>`. The challenge names the token type, the issuer, an optional 32-byte redemption context and optional origin names. A client that supports the scheme gets a token from the issuer, after an attester (on Apple devices, Apple) has vouched for the device, and repeats the request with `Authorization: PrivateToken token=<token>`.

Apple ships this as Private Access Tokens since iOS 16 and macOS Ventura, using token type 2, publicly verifiable blind RSA (2048-bit). Publicly verifiable means the origin checks the token with the issuer's public key alone: the token's authenticator is an RSA-PSS signature over the token type, nonce, challenge digest and key ID. No call to the issuer is needed, so verification works offline once the operator has pinned the key. Go's standard library can do it.

## What the origin learns

That some attester vouched for the device and some issuer signed the token, nothing else: the token is not linkable to the device, the issuance or other tokens. Its presence does reveal that the visitor's device and browser support the scheme, which in practice means a recent Apple device with Safari.

## Which issuers an independent site can use

This is the blocker. The issuers named in public documentation are Cloudflare's and Fastly's, and the hosts Apple and others point to for testing are demo issuers (`demo-pat.issuer.cloudflare.com`, `demo-issuer.private-access-tokens.fastly.com`). Cloudflare's own documentation, dated July 2026, describes Privacy Pass as not self-serve: production deployments are a managed engagement, and production issuers accept requests only from authenticated attesters. No source found here documents a production issuer that any website may name in its challenges without an agreement. A site can run its own issuer, but its tokens are only worth what its own attester checks, and Apple devices only fetch tokens from issuers Apple works with.

## Fit with SweetCaptcha's modes

- **Standard mode:** a valid token from a trusted issuer is good evidence of a real device with an attested user, and could replace the task or the checkbox. It would help accessibility most for people who cannot do tasks.
- **Strict mode:** the visitor's device contacts the attester and issuer, not the site, and the origin learns no device property beyond support for the scheme. Even so, strict mode promises a check that does not depend on the device, so the token could at most shorten proof of work, not replace it.
- **Offline operation:** fine with pinned keys. Key rotation means the operator updates the key, or SweetCaptcha fetches the issuer directory (`/.well-known/private-token-issuer-directory`), which breaks the no-egress promise of the strict stack unless it is opt-in.

## Conclusion

Not now. The origin side is small (a challenge endpoint, token parsing, an RSA-PSS check and a spent-token store), but without a production issuer that independent sites may use, it would only work against demo issuers, and shipping it would suggest a benefit visitors can't get. Revisit when an issuer documents open use by any origin, or when browsers other than Safari fetch tokens for arbitrary sites. Signed agents (#117), which follow a related IETF effort for automated clients, are implemented already.

## Sources

- RFC 9577, Privacy Pass HTTP authentication scheme: https://www.rfc-editor.org/rfc/rfc9577.html
- IANA Privacy Pass token types: https://www.iana.org/assignments/privacy-pass/
- Apple, "Challenge: Private Access Tokens" (2022): https://developer.apple.com/news/?id=huqjyh7k
- Cloudflare, Privacy Pass production deployment testing (2026): https://developers.cloudflare.com/privacy-pass/production-deployment-testing/
- M. Bernard, "Supporting Private Access Tokens on your web server" (2023), a worked origin implementation: https://mercedesbernard.com/blog/supporting-pats/
