# Phishing & Social Engineering Defense Guide
- doc_id: KB-01
- category: phishing
- source_reference: CISA Phishing Guidance (cisa.gov/secure-our-world/recognize-and-report-phishing) & OWASP Phishing Awareness

## What Is Phishing?
Phishing is a social engineering attack where attackers impersonate trusted institutions—such as banks, payment portals, government welfare schemes, email providers, or courier services—to trick users into entering passwords, one-time passwords (OTPs), banking PINs, or personal identity numbers on fraudulent web pages.

## Common Warning Indicators in URLs
1. **Urgent or deceptive keywords in the domain or path**: Terms like `verify`, `account-suspended`, `kyc-update`, `signin`, `secure-login`, `claim-reward`, or `webscr` placed on an unrelated domain.
2. **Brand name in a subdomain or path**: Example `paypal.com.account-verify-login.xyz`. Here, the real registered domain is `account-verify-login.xyz`, NOT `paypal.com`. Attackers rely on users reading only the left side of the address.
3. **Uncommon or high-abuse top-level domains (TLDs)**: Domains ending in `.xyz`, `.top`, `.tk`, `.ml`, `.gq`, `.click`, or `.zip` used to imitate well-known brands.
4. **Insecure HTTP on login or payment pages**: Legitimate financial and account portals require HTTPS; however, HTTPS alone does NOT guarantee a site is safe because attackers also obtain free TLS certificates.
5. **Newly registered or random-looking domains**: High-entropy domains with excessive hyphens or digits are frequently generated for short-lived phishing campaigns.

## Safe Actions for Users
- **Do not enter credentials, OTPs, card numbers, or government IDs** on a flagged link.
- **Close the page immediately** and navigate to the official website manually by typing the known address or using an official verified app.
- **Verify urgent requests independently** by calling the official customer care number printed on the back of your bank card or official portal—never the phone number shown in the suspicious message.
- **If you already submitted a password**: Immediately change that password on the legitimate site (and anywhere else you reused it), enable multi-factor authentication (MFA), and monitor account transactions.
- **If you shared financial/OTP details**: Contact your bank or payment provider immediately to freeze the card or account and report the incident to your national cybercrime helpline (e.g., CERT-In / 1930 in India, or local equivalent).
