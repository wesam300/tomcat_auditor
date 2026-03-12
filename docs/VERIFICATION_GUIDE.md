# Verifying Findings in Tomcat Auditor Reports

A practical guide to manually verifying that reported findings are true positives rather than false positives.

---

## 1. Understanding Each Finding in the Report

Each finding in the report typically includes:

| Field | Purpose |
|-------|--------|
| **Title** | Name of the finding (e.g. PUT upload accepted, Exploitable servlet) |
| **Description** | What was observed |
| **Details** | **Evidence**: URL, status code, and sometimes a response snippet |
| **Recommendation** | Suggested remediation |

**Verification basis:** Reproduce the **Details** manually to confirm the finding is real.

---

## 2. Verification by Finding Type

### a) PUT Request Acceptance (File Upload)

**What the scanner does:** Sends a `PUT` request to a path (e.g. `/pentest_test.txt`) and treats 200/201/204 as a hit.

**How to verify:**

1. **Reproduce the request:**
   ```bash
   curl -X PUT -d "test_content" "http://target:8090/pentest_test.txt"
   ```
2. **Confirm the file exists:**
   ```bash
   curl "http://target:8090/pentest_test.txt"
   ```
   - If the uploaded content is returned → finding is **valid** (server allows file upload).
   - If you get 404 or an error page → likely **false positive** (server returned 200 but did not actually write the file).

---

### b) CVE Findings (e.g. CVE-2025-24813)

**What the scanner does:** Detects Tomcat version and compares it to a CVE list; may test PUT with `Content-Range`.

**How to verify:**

1. **Get Tomcat version:** From the report or from response headers (e.g. `Server: Apache-Coyote/1.1`) or page content.
2. **Check the CVE:** Look up the CVE on [NVD](https://nvd.nist.gov/) or [Apache Tomcat Security](https://tomcat.apache.org/security.html) and confirm **affected versions** include your target.
3. **Re-run the test:** If the CVE documents a specific request (e.g. PUT + Content-Range), replay it and compare with the documented “vulnerable” behaviour.

---

### c) “Exploitable servlet accessible” (e.g. Snoop JSP, Session Example)

**What the scanner does:** Requests a URL (e.g. `/examples/jsp/snp/snoop.jsp`) and flags it if status is **200** and response size is above a threshold.

**False positive risk:** The server may return **200** with a **login page** or a generic page instead of the real servlet content. The report then says “servlet accessible” while no sensitive information is exposed.

**How to verify:**

1. Open the **same URL** from the report in a browser (or `curl -v "http://target:8090/examples/jsp/snp/snoop.jsp"`).
2. Inspect the content:
   - If you see **real server info** (JVM, paths, environment variables, sessions) → finding is **valid**.
   - If you see a **login page** or generic content with no sensitive data → likely **false positive**; the path returns 200 but does not expose the dangerous servlet.

If “Extracted Info” in the report only contains things like `login.css`, `viewport`, `top.location.href` and no “Server Info”, “JVM”, or “Session” data, the response was probably an application page (e.g. login), not the sensitive servlet — treat as false positive unless you prove otherwise.

---

### d) TRACE Method Enabled

**Verify:**
```bash
curl -X TRACE "http://target:8090/"
```
If the response is **200** and echoes the request body → finding is valid. If 405 or 403 → TRACE is not enabled in the dangerous sense.

---

### e) Manager / Tomcat Administration Exposed

**Verify:** Open the URL from the report (e.g. `/manager/html`).
- If you see the management UI (app list, Deploy/Undeploy) → finding is valid.
- If you get a username/password prompt (401) only → the path exists but is protected; the report may note “Auth-protected management path”, which is still useful for hardening.

---

## 3. Quick Summary

| Step | Benefit |
|------|--------|
| Read **Details** for each finding | Know the URL, status, and evidence the scanner used |
| Reproduce the request (curl or browser) | Confirm behaviour matches the scan |
| Check **actual content**, not just 200 | Avoid false positives (e.g. 200 with login page instead of servlet) |
| Compare Tomcat version with CVE | Ensure the CVE applies to your version |
| Test “exploitation” with minimal impact (e.g. GET after PUT) | Prove the finding is exploitable |

This way you can classify each finding as **valid**, **false positive**, or **needs further testing** (e.g. after login or from another network).
