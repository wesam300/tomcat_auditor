# Report Validity and Bug Bounty Use

## Summary

- Reports can mix **real issues** with **false positives**. Manual verification is recommended.
- Many CVEs listed in the tool’s database target **Tomcat 9.x**. A server running **Tomcat 7.x** may be flagged for CVEs that do not apply to that version.
- Focus manual verification on: **Ghostcat (CVE-2020-1938)**, **Partial PUT (e.g. CVE-2024-50379 / CVE-2025-24813)**, **Manager interface**, and optionally **CVE-2020-9484**.

---

## Why “These CVEs Don’t Apply”

### Version mismatch

The scanner uses a CVE list oriented toward **Tomcat 9.x** (e.g. “fixed in 9.0.99”). It compares the **detected version** to that:

- **Tomcat 7.0.94** → comparison with 9.0.99 can mark many CVEs as applicable when they are **not** (e.g. CVE-2025-24813, CVE-2024-50379 affect 8.5+, 9, 10, 11, not 7.x).
- For **Tomcat 9.0.40**, CVE-2024-50379 may be valid if the version is older than the fixed release.

Always check NVD or Apache Tomcat security advisories for **affected versions** before treating a finding as valid.

---

## What to Verify Manually

### 1) Ghostcat (CVE-2020-1938)

- **When it applies:** Tomcat 7/8/9 with **AJP port 8009** exposed.
- **Outcome:** Read files (e.g. `web.xml`, JSP source); possible RCE if file upload is available.
- **Check:** `nmap -p 8009 <target>`; use a known PoC (e.g. [Ghostcat-CNVD-2020-10487](https://github.com/00theway/Ghostcat-CNVD-2020-10487)); try reading `WEB-INF/web.xml`.

### 2) Partial PUT (CVE-2024-50379 / CVE-2025-24813)

- **When it applies:** Tomcat 9 (or 8.5/10/11) with Default Servlet writable and Partial PUT supported.
- **Outcome:** Upload JSP and achieve RCE.
- **Check:** Confirm PUT with `Content-Range` is accepted; use a documented PoC to upload a benign JSP and verify execution.

### 3) Manager (`/manager/html`)

- If the interface is exposed and credentials are available (default or leaked), deployment of a WAR can lead to RCE.
- **Check:** Open the URL; if prompted, test only with authorized credentials or in a bug-bounty scope that allows it.

### 4) CVE-2020-9484 (Deserialization)

- Requires FileStore for session and ability to upload a file into the session directory. Verify with a known PoC if conditions match.

---

## Recommendations for Bug Bounty

1. **Do not rely on the report alone.** Confirm findings with manual steps and, where applicable, a minimal PoC (e.g. file read, JSP execution).
2. **When reporting:** Include Tomcat version, steps to reproduce, screenshots or video, and CVE references.
3. **Scope and rules:** Only test in-scope assets and follow the program’s rules; avoid destructive or out-of-scope actions.

---

## License / Use

For educational and authorized security testing only. Do not use against systems without permission.
