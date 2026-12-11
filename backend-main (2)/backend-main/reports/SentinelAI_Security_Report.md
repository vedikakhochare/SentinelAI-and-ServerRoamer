# SentinelAI Security Report

**Generated:** 09 December 2026 at 05:04:02
**Expires:** 10 December 2026 at 05:04:02
**Time Zone:** Asia/Kolkata
**Target:** http://localhost:5173
**Report Type:** Compiled Security Report

> Local SentinelAI report files are retained for 24 hours and are then automatically removed.

---

## Executive Summary

No exploit was confirmed in the tested surfaces. 1 security configuration or data exposure item(s) were observed for review.

### Project Security Results

| Result | Count |
|---|---:|
| Confirmed vulnerabilities | 0 |
| Observed exposures | 1 |
| Inconclusive | 1 |
| No issue observed in tested surfaces | 23 |
| Additional attack classes with no matching route/input/context | 19 |
| Runtime tests | 25 |
| Planned probes | 0 |
| Skipped probes | 0 |
| Unknown probes | 0 |
| Failed tests | 0 |
| Runtime duration | 838 ms |

### SentinelAI Runtime Engine Self-Test

| Result | Count |
|---|---:|
| Controlled fixtures | 44 |
| Successfully detected | 27 |
| Inconclusive | 1 |
| Failed tests | 0 |
| Detection coverage | 27 / 44 |

> Safe Simulation validates SentinelAI against controlled synthetic vulnerability fixtures. These detections are scanner self-test results and are not project vulnerabilities.

## Static Analysis Findings

No static analysis findings were reported.

## AI Analysis Findings

No AI analysis findings were reported.

## Sensitive Data Exposure

No sensitive-data exposure was detected in the runtime responses checked during this scan.

## Project Runtime Validation

**Coverage:** 25 checks attempted; 19 additional classes have no matching route/input/context at this URL.

| Check | Verdict | Target | HTTP |
|---|---|---|---:|
| SQL Injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| SQL Injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| SQL Injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| nosqli | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| nosqli | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| Command Injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| Command Injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| Command Injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| Code Injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| ssti | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| ssti | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| ldap_injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| ldap_injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| xpath_injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| xpath_injection | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| Cross-Site Scripting (XSS) | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| Cross-Site Scripting (XSS) | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| open_redirect | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| cors | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| security_headers | Observed Exposure | http://localhost:5173/ | 200 |
| cookie_security | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| unsafe_http_methods | Needs Review | http://localhost:5173/ | 204 |
| sensitive_data | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| debug_exposure | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| directory_listing | No Issue Observed in Tested Surface | http://localhost:5173/ | 200 |
| xxe | No Matching Surface Found |  |  |
| prototype_pollution | No Matching Surface Found |  |  |
| insecure_deserialization | No Matching Surface Found |  |  |
| Path Traversal | No Matching Surface Found |  |  |
| lfi | No Matching Surface Found |  |  |
| file_upload | No Matching Surface Found |  |  |
| Authentication Bypass | No Matching Surface Found |  |  |
| idor | No Matching Surface Found |  |  |
| jwt | No Matching Surface Found |  |  |
| csrf | No Matching Surface Found |  |  |
| mass_assignment | No Matching Surface Found |  |  |
| race_condition | No Matching Surface Found |  |  |
| business_logic | No Matching Surface Found |  |  |
| ssrf | No Matching Surface Found |  |  |
| host_header_injection | No Matching Surface Found |  |  |
| websocket_security | No Matching Surface Found |  |  |
| graphql_security | No Matching Surface Found |  |  |
| request_smuggling | No Matching Surface Found |  |  |
| cache_poisoning | No Matching Surface Found |  |  |

### Probe 1: SQL Injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%27+OR+%271%27%3D%271`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The SQL injection probe did not produce a supported differential SQL signal.

### Probe 2: SQL Injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%27+AND+%271%27%3D%272`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The SQL injection probe did not produce a supported differential SQL signal.

### Probe 3: SQL Injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%27+OR+1%3D1+--`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The SQL injection probe did not produce a supported differential SQL signal.

### Probe 4: nosqli

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%7B%22%24ne%22%3Anull%7D`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The NoSQL injection probe did not produce a supported differential signal.

### Probe 5: nosqli

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%7B%22%24gt%22%3A%22%22%7D`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The NoSQL injection probe did not produce a supported differential signal.

### Probe 6: Command Injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=localhost%3Becho+SENTINELAI_CANARY`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The command-injection probe did not produce supported execution evidence.

### Probe 7: Command Injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=localhost%26%26echo+SENTINELAI_CANARY`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The command-injection probe did not produce supported execution evidence.

### Probe 8: Command Injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=localhost%7Cecho+SENTINELAI_CANARY`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The command-injection probe did not produce supported execution evidence.

### Probe 9: Code Injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=process.env`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The code-injection probe did not produce supported execution evidence.

### Probe 10: ssti

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%7B%7B7*7%7D%7D`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The template-injection probe did not produce supported expression-evaluation evidence.

### Probe 11: ssti

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%24%7B7*7%7D`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The template-injection probe did not produce supported expression-evaluation evidence.

### Probe 12: ldap_injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=*%29%28uid%3D*%29%29%28%7C%28uid%3D*`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The LDAP injection probe did not produce a supported differential signal.

### Probe 13: ldap_injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=*%29%28%7C%28uid%3D*%29%29`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The LDAP injection probe did not produce a supported differential signal.

### Probe 14: xpath_injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%27+or+%271%27%3D%271`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The XPath injection probe did not produce a supported differential signal.

### Probe 15: xpath_injection

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%27+or+%27%27%3D%27`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The XPath injection probe did not produce a supported differential signal.

### Probe 16: Cross-Site Scripting (XSS)

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%3Cscript%3Ealert%281%29%3C%2Fscript%3E`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The tested XSS payload was not reflected.

### Probe 17: Cross-Site Scripting (XSS)

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The tested XSS payload was not reflected.

### Probe 18: open_redirect

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/?sentinelai_probe=https%3A%2F%2Fexample.invalid`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The open-redirect probe did not produce the expected controlled redirect.

### Probe 19: cors

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The supported CORS misconfiguration signal was not reproduced.

### Probe 20: security_headers

- **Verdict:** Observed Exposure
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

### Probe 21: cookie_security

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

The project endpoint responded but did not set a cookie; cookie flags were not applicable for this response.

### Probe 22: unsafe_http_methods

- **Verdict:** Needs Review
- **Target:** `http://localhost:5173/`
- **Request:** `OPTIONS http://localhost:5173/`
- **HTTP Status:** 204
- **Content Type:** empty
- **Response Size:** 0 bytes

**Assessment**

The server did not provide an Allow header for HTTP method analysis.

### Probe 23: sensitive_data

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

No supported sensitive-data exposure signal was observed.

### Probe 24: debug_exposure

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

No supported debug-information exposure was observed.

### Probe 25: directory_listing

- **Verdict:** No Issue Observed in Tested Surface
- **Target:** `http://localhost:5173/`
- **Request:** `GET http://localhost:5173/`
- **HTTP Status:** 200
- **Content Type:** text/html
- **Response Size:** 612 bytes

**Assessment**

No directory-index exposure was observed.

### Probe 26: xxe

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: XML External Entity requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: XML External Entity requires a compatible endpoint; none was discovered.

### Probe 27: prototype_pollution

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Prototype Pollution requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: Prototype Pollution requires a compatible endpoint; none was discovered.

### Probe 28: insecure_deserialization

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Insecure Deserialization requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: Insecure Deserialization requires a compatible endpoint; none was discovered.

### Probe 29: Path Traversal

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Path Traversal has no safe test payload implemented.

**Assessment**

Not tested: Path Traversal has no safe test payload implemented.

### Probe 30: lfi

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Local File Inclusion has no safe test payload implemented.

**Assessment**

Not tested: Local File Inclusion has no safe test payload implemented.

### Probe 31: file_upload

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Unsafe File Upload requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: Unsafe File Upload requires a compatible endpoint; none was discovered.

### Probe 32: Authentication Bypass

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Authentication Bypass requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: Authentication Bypass requires a compatible endpoint; none was discovered.

### Probe 33: idor

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: IDOR / BOLA requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: IDOR / BOLA requires a compatible endpoint; none was discovered.

### Probe 34: jwt

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: JWT Security requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: JWT Security requires a compatible endpoint; none was discovered.

### Probe 35: csrf

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Cross-Site Request Forgery requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: Cross-Site Request Forgery requires a compatible endpoint; none was discovered.

### Probe 36: mass_assignment

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Mass Assignment requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: Mass Assignment requires a compatible endpoint; none was discovered.

### Probe 37: race_condition

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Race Condition requires application-specific state, identity, or callback context.

**Assessment**

Not tested: Race Condition requires application-specific state, identity, or callback context.

### Probe 38: business_logic

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Business Logic Flaw requires application-specific state, identity, or callback context.

**Assessment**

Not tested: Business Logic Flaw requires application-specific state, identity, or callback context.

### Probe 39: ssrf

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Server-Side Request Forgery requires application-specific state, identity, or callback context.

**Assessment**

Not tested: Server-Side Request Forgery requires application-specific state, identity, or callback context.

### Probe 40: host_header_injection

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Host Header Injection requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: Host Header Injection requires a compatible endpoint; none was discovered.

### Probe 41: websocket_security

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: WebSocket Security requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: WebSocket Security requires a compatible endpoint; none was discovered.

### Probe 42: graphql_security

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: GraphQL Security requires a compatible endpoint; none was discovered.

**Assessment**

Not tested: GraphQL Security requires a compatible endpoint; none was discovered.

### Probe 43: request_smuggling

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: HTTP Request Smuggling requires application-specific state, identity, or callback context.

**Assessment**

Not tested: HTTP Request Smuggling requires application-specific state, identity, or callback context.

### Probe 44: cache_poisoning

- **Verdict:** No Matching Surface Found
- **Coverage note:** No matching route/input/context: Web Cache Poisoning requires application-specific state, identity, or callback context.

**Assessment**

Not tested: Web Cache Poisoning requires application-specific state, identity, or callback context.

## Scanner Self-Test Details

| Controlled Check | Result | HTTP |
|---|---|---:|
| SQL Injection | Detected | 200 |
| SQL Injection | Detected | 200 |
| SQL Injection | Detected | 200 |
| nosqli | Detected | 200 |
| nosqli | Detected | 200 |
| Command Injection | Detected | 200 |
| Command Injection | Detected | 200 |
| Command Injection | Detected | 200 |
| Code Injection | Detected | 200 |
| ssti | Detected | 200 |
| ssti | Detected | 200 |
| ldap_injection | Detected | 200 |
| ldap_injection | Detected | 200 |
| xpath_injection | Detected | 200 |
| xpath_injection | Detected | 200 |
| xxe | No Issue Observed in Tested Surface | 200 |
| prototype_pollution | No Issue Observed in Tested Surface | 200 |
| insecure_deserialization | No Issue Observed in Tested Surface | 200 |
| Path Traversal | Detected | 200 |
| lfi | Detected | 200 |
| file_upload | No Issue Observed in Tested Surface | 200 |
| Authentication Bypass | Detected | 200 |
| idor | No Issue Observed in Tested Surface | 200 |
| jwt | No Issue Observed in Tested Surface | 200 |
| csrf | No Issue Observed in Tested Surface | 200 |
| mass_assignment | No Issue Observed in Tested Surface | 200 |
| race_condition | No Issue Observed in Tested Surface | 200 |
| business_logic | No Issue Observed in Tested Surface | 200 |
| Cross-Site Scripting (XSS) | Detected | 200 |
| Cross-Site Scripting (XSS) | Detected | 200 |
| open_redirect | Detected | 302 |
| ssrf | Detected | 200 |
| host_header_injection | No Issue Observed in Tested Surface | 200 |
| websocket_security | No Issue Observed in Tested Surface | 200 |
| graphql_security | No Issue Observed in Tested Surface | 200 |
| cors | Detected | 200 |
| security_headers | Detected | 200 |
| cookie_security | Detected | 200 |
| unsafe_http_methods | Detected | 200 |
| request_smuggling | No Issue Observed in Tested Surface | 200 |
| cache_poisoning | No Issue Observed in Tested Surface | 200 |
| sensitive_data | Detected | 200 |
| debug_exposure | Needs Review | 500 |
| directory_listing | Needs Review | 200 |

These controlled results verify that the runtime scanner can detect its known synthetic fixtures. They do not represent vulnerabilities in the project target.

## Project Validation Execution

- **Step 1:** Initializing controlled validation against the local project runtime. — started
- **Step 2:** Docker 29.10.1 is available. — success
- **Step 3:** Required sandbox images are available. — success
- **Step 4:** Controlled bridge network created with local host access. — success
- **Step 5:** Local project runtime http://localhost:5173 is available through the temporary SentinelAI validation proxy. — success
- **Step 6:** 35 runtime validation plan(s) created. — success
- **Step 7:** 44 validation attack(s) completed. — success
- **Step 8:** Validation evidence normalized and verdicts generated. — success

## Safe Simulation Execution

- **Step 1:** Initializing isolated Safe Simulation environment. — started
- **Step 2:** Docker 29.10.1 is available. — success
- **Step 3:** Required sandbox images are available. — success
- **Step 4:** Isolated internal Docker network created for Safe Simulation. — success
- **Step 5:** Synthetic Safe Simulation target started at http://target:8080. — running
- **Step 6:** Synthetic Safe Simulation target is healthy inside the isolated sandbox at http://target:8080. — success
- **Step 7:** 35 runtime validation plan(s) created. — success
- **Step 8:** 44 validation attack(s) completed. — success
- **Step 9:** Validation evidence normalized and verdicts generated. — success

---

*Generated automatically by SentinelAI.*
