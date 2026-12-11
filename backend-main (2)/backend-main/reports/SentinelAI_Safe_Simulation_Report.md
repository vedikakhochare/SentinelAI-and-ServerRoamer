# SentinelAI Safe Simulation Report

**Generated:** 2026-12-08T23:27:19.583Z
**Report Type:** Synthetic Scanner Self-Test
**Project Vulnerabilities Confirmed:** No

> These checks use controlled synthetic security fixtures.
> They do not represent vulnerabilities in the opened project.

## Summary

- Synthetic attack records: 44
- Validation records: 44

## Synthetic Check Results

| Check | Verdict |
|---|---|
| sqli | success |
| sqli | success |
| sqli | success |
| nosqli | success |
| nosqli | success |
| cmdi | success |
| cmdi | success |
| cmdi | success |
| code_injection | success |
| ssti | success |
| ssti | success |
| ldap_injection | success |
| ldap_injection | success |
| xpath_injection | success |
| xpath_injection | success |
| xxe | inconclusive |
| prototype_pollution | inconclusive |
| insecure_deserialization | inconclusive |
| path_traversal | success |
| lfi | success |
| file_upload | inconclusive |
| auth_bypass | success |
| idor | inconclusive |
| jwt | inconclusive |
| csrf | inconclusive |
| mass_assignment | inconclusive |
| race_condition | inconclusive |
| business_logic | inconclusive |
| xss | success |
| xss | success |
| open_redirect | success |
| ssrf | success |
| host_header_injection | inconclusive |
| websocket_security | inconclusive |
| graphql_security | inconclusive |
| cors | success |
| security_headers | success |
| cookie_security | success |
| unsafe_http_methods | success |
| request_smuggling | inconclusive |
| cache_poisoning | inconclusive |
| sensitive_data | success |
| debug_exposure | inconclusive |
| directory_listing | inconclusive |

## Scope and Limitations

Safe Simulation tests SentinelAI against synthetic fixtures.
Successful detections verify scanner behavior only.
They do not confirm vulnerabilities in the project.

Use the separate Project Validation report for actual
application security testing results.
