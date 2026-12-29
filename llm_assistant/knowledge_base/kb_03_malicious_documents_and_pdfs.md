# Malicious Documents, PDFs & Embedded Links
- doc_id: KB-03
- category: document_threat
- source_reference: NIST SP 800-83 (Guide to Malware Incident Prevention) & OWASP File Upload / Document Security Guidance

## Why PDFs and Office Documents Can Be Dangerous
Documents (PDF, DOCX, XLSX, PPTX, RTF) are frequently used as initial infection vectors because users expect invoices, government scheme notices, resumes, or bank statements in document form. Even when a document looks visually normal, its internal structure can contain active elements:

1. **Embedded JavaScript (`/JS`, `/JavaScript`)**: Scripts inside a PDF that run automatically or on user clicks to exploit viewer bugs or trigger redirections. Note that some legitimate interactive forms use benign JavaScript, so ML classifiers weigh JavaScript alongside obfuscation and structural anomalies.
2. **Automatic Execution Actions (`/OpenAction`, `/AA`)**: Instructions telling the PDF reader to perform an action immediately when the file opens without asking the user.
3. **Launch and External Execution (`/Launch`, `/GoToR`, `/SubmitForm`)**: Commands that attempt to launch an external program, fetch a remote file, or send form data to an attacker's server.
4. **Embedded Files & Obfuscated Streams (`/EmbeddedFile`, `/ObjStm`, `/JBIG2Decode`)**: Hidden payloads or heavily compressed/obfuscated objects used to conceal malicious content from basic scanners.
5. **Malicious Embedded URLs**: A PDF itself may contain no exploit code, yet include clickable phishing links (such as fake KYC or subsidy claim links). SentinelX extracts embedded URLs from documents and evaluates them with the URL threat engine and tracks them for delayed weaponization.
6. **Office Macros & Remote Templates**: VBA macros (`auto-open`, `auto-exec`) or external template injections in Word/Excel/PowerPoint files that execute system commands when "Enable Content" is clicked.
7. **Disguised Executables**: Files renamed with double extensions (e.g., `invoice.pdf.exe`) or whose file header magic bytes match an executable instead of a real PDF.

## Preventive Recommendations
- **Do not open or enable editing/macros** on documents flagged as `MALICIOUS` or `SUSPICIOUS`.
- Keep your PDF reader and operating system updated to patch parser vulnerabilities, and disable JavaScript in your PDF viewer settings when not required.
- Open untrusted documents only inside a sandboxed viewer (such as a modern browser's built-in sandboxed PDF preview) if verification is strictly necessary—and never click unverified links inside them.
- Quarantine or permanently delete unverified attachments from unknown senders, and confirm unexpected invoices or scheme notices through official channels.
