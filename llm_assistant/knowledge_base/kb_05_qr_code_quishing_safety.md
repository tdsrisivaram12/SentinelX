# QR Code Phishing (Quishing) Safety Guide
- doc_id: KB-05
- category: qr_scam
- source_reference: FTC & CISA QR Code Security Advisories

## How QR Code Scams Work
QR codes encode URLs, payment instructions, Wi-Fi credentials, or text in a format humans cannot read by eye. Attackers exploit this opacity ("quishing") by:
1. Placing malicious stickers over legitimate QR posters at shops, parking meters, or public notice boards.
2. Sending QR codes in emails, SMS, or WhatsApp messages claiming you must scan the code to **receive money**, claim a refund, or complete urgent KYC verification.
3. Encoding shortened or brand-spoofing URLs inside QR images so users open phishing pages on mobile devices where the full URL bar is harder to inspect.

## Important Payment Safety Rule
In UPI and digital payment systems, **you NEVER need to scan a QR code or enter your UPI PIN to RECEIVE money**. Scanning a QR code and entering a PIN authorizes an **outgoing payment** from your account.

## Preventive Recommendations
- Always inspect the decoded URL before opening it—SentinelX decodes QR images and evaluates embedded URLs without visiting them.
- Be suspicious of QR codes received in unsolicited messages claiming urgent account verification, prize winnings, or refunds.
- Inspect physical QR stickers for signs of tampering (a sticker pasted over an existing printed sign).
- If a QR code decodes to a flagged phishing or malware link, do not visit it and report the poster or sender.
