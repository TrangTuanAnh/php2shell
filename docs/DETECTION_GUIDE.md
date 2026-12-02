# CVE-2024-4577 Detection Guide (Blue Team Playbook)

## Network Indicators

### HTTP Request Patterns

Look for these patterns in HTTP traffic:

| Pattern | Location | Significance |
|---------|----------|-------------|
| `%AD` or `%ad` | Query string | Soft hyphen bypass character |
| `%C0%AD` | Query string | Overlong UTF-8 encoding variant |
| `auto_prepend_file` | Query string | PHP config injection |
| `auto_append_file` | Query string | PHP config injection |
| `php://input` | Query string | Stream wrapper for POST body execution |
| `php://filter` | Query string | Stream wrapper for file read |
| `allow_url_include` | Query string | Enables remote inclusion |
| `php-cgi` | URI path | Targeting CGI binary directly |

### Typical Exploit Request

```http
POST /php-cgi/php-cgi.exe?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

<?php system('whoami'); ?>
```

## Log Analysis

### Apache Access Log

Search for indicators in Apache combined log format:

```bash
# Find Best-Fit bypass attempts
grep -iE '%[Aa][Dd]' /var/log/apache2/access.log

# Find PHP config injection
grep -i 'auto_prepend_file\|auto_append_file' /var/log/apache2/access.log

# Find php://input usage
grep -i 'php://input\|php://filter' /var/log/apache2/access.log

# Combined detection
grep -iE '(%[Aa][Dd]).*(auto_prepend|php://)' /var/log/apache2/access.log
```

### Apache Error Log

Look for unexpected PHP-CGI child processes or errors:

```bash
grep -i 'php-cgi\|cgi.*error' /var/log/apache2/error.log
```

## SIEM Queries

### Splunk

```spl
index=web sourcetype=access_combined
| where match(uri_query, "(?i)%[Aa][Dd]")
  AND (match(uri_query, "auto_prepend_file") OR match(uri_query, "php://input"))
| stats count by src_ip, uri, status
| sort -count
```

### Elasticsearch / Kibana (KQL)

```
http.request.uri.query: (*%AD* OR *%ad*) AND http.request.uri.query: (*auto_prepend_file* OR *php://input*)
```

## Host Indicators

### Processes

- Unexpected child processes spawned by `php-cgi` or `www-data`
- `cmd.exe` or `powershell.exe` launched by web server process
- `certutil.exe` with download flags
- Suspicious network connections from PHP process

### File System

- New `.php` files in web-accessible directories (webshells)
- Files created by `www-data` or `IUSR` user outside expected paths
- Modified `php.ini` or Apache configuration files
- Dropped executables or scripts in temp directories

## Incident Response

### Immediate Actions

1. **Patch PHP** to 8.3.8+ / 8.2.20+ / 8.1.29+
2. **Switch from CGI mode** to PHP-FPM or mod_php
3. If patching is not immediately possible, **add WAF rules** (see `defense/modsecurity/`)
4. **Search logs** for indicators of compromise
5. **Check for webshells** in document roots and temp directories

### Temporary Mitigation (Apache RewriteRule)

```apache
RewriteEngine On
RewriteCond %{QUERY_STRING} ^%ad [NC]
RewriteRule .? - [F,L]
```

### XAMPP Mitigation

Comment out the ScriptAlias in `httpd-xampp.conf`:

```apache
# ScriptAlias /php-cgi/ "C:/xampp/php/"
```
