# CVE Timeline: From CVE-2012-1823 to CVE-2024-4577

## 2012: The Original Vulnerability

### CVE-2012-1823 — PHP CGI Argument Injection

- **Discovered**: 2012
- **Mechanism**: PHP-CGI interprets query string content as CLI arguments when no `=` sign is present
- **Impact**: Remote Code Execution via `-d` flag injection
- **Fix**: PHP added a sanitizer that rejects query strings beginning with `-` (0x2D)
- **Affected**: PHP before 5.3.12 and 5.4.x before 5.4.2

## 2024: The Bypass

### CVE-2024-4577 — PHP CGI Argument Injection via Best-Fit Mapping

| Date | Event |
|------|-------|
| 2024-05-07 | Orange Tsai (DEVCORE) reports vulnerability to PHP team |
| 2024-05-07 | PHP developers confirm the issue |
| 2024-05-16 | First patch released for review |
| 2024-05-18 | Second patch iteration |
| 2024-05-20 | PHP enters release preparation |
| 2024-06-06 | PHP 8.3.8, 8.2.20, 8.1.29 released with fix |
| 2024-06-07 | watchTowr Labs publishes public PoC (1 day after patch) |
| 2024-06-07 | First exploitation attempts observed in the wild |
| 2024-06-08 | Mass scanning begins (GreyNoise, Shadowserver) |
| 2024-06-12 | CISA adds to Known Exploited Vulnerabilities (KEV) catalog |
| 2024-06-12 | Akamai observes TellYouThePass ransomware using CVE-2024-4577 |

## In-the-Wild Exploitation

### Threat Actors

| Actor / Malware | Activity |
|-----------------|----------|
| TellYouThePass | Ransomware deployment via CVE-2024-4577 |
| Muhstik Botnet | Adding vulnerable servers to DDoS botnet |
| RedTail | Cryptominer deployment |
| XMRig | Monero cryptomining |
| Gh0st RAT | Remote access trojan deployment |
| Cobalt Strike | C2 beacon deployment |

### Attack Vectors Observed

- Direct RCE via `system()` / `shell_exec()`
- PowerShell download cradles
- `certutil.exe` file drops
- PHP webshell deployment
- Reverse shell establishment

### Targeted Paths

```
/php-cgi/php-cgi.exe
/cgi-bin/php-cgi.exe
/index.php
/php-cgi/php.exe
```

## Key Lessons

1. **Defense-in-depth matters**: A 12-year-old fix was bypassed by a character encoding edge case
2. **Platform-specific behavior**: Windows Best-Fit mapping was not considered in PHP's Linux-centric security model
3. **Patch quickly**: Exploitation began within 24 hours of public PoC release
4. **CGI is legacy**: Modern PHP deployments should use PHP-FPM, not CGI mode
