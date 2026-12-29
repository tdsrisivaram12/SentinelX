# URL Spoofing, Homoglyphs & Brand Impersonation
- doc_id: KB-02
- category: url_spoofing
- source_reference: Unicode Technical Report #36 (Unicode Security Considerations) & ICANN IDN Guidelines

## Homoglyph and IDN Punycode Attacks
A homoglyph attack uses visually similar characters from different alphabets (such as Cyrillic `а`, Greek `ο`, or digits `1`/`0`) to mimic a legitimate domain name. For example, replacing Latin `a` with Cyrillic `а` in `apple.com` produces an Internationalized Domain Name (IDN) whose underlying DNS representation begins with the Punycode prefix `xn--` (for example, `xn--pple-43d.com`).

ASCII lookalike spoofing uses similar-looking Latin characters or digits, such as `paypa1.com` (digit `1` instead of `l`), `rnicrosoft.com` (`r`+`n` resembling `m`), or `g00gle.com`.

## Typosquatting and Combosquatting
- **Typosquatting**: Registering a common misspelling of a popular domain (e.g., `paypai.com` or `googel.com`) to catch typing mistakes.
- **Combosquatting**: Combining a real brand name with extra trust words in the registered domain (e.g., `paypal-secure-login.com` or `sbi-kyc-helpdesk.net`). Because the registered domain is not owned by the brand, it is controlled by a third party.
- **URL Redirection and Open Redirects**: Attackers wrap malicious links inside legitimate redirectors (e.g., search or tracking redirect parameters) to hide the final destination. SentinelX unwraps known redirect wrappers before evaluating the target.

## Shared Hosting Nuance
Platforms such as `github.io`, `pages.dev`, `vercel.app`, and cloud storage hosts serve millions of legitimate projects alongside occasional abusive pages. A single flagged URL on a shared host indicates risk for that specific path or subdomain—not necessarily for the entire hosting provider.

## Preventive Recommendations
- Inspect the **registrable domain** immediately before the first single `/` (e.g., `example.com` in `https://login.example.com/auth`).
- Treat any domain starting with `xn--` that claims to be a familiar global brand as high risk unless independently verified.
- Use a password manager: password managers check the true underlying domain name and will refuse to autofill passwords on homoglyph or lookalike sites.
