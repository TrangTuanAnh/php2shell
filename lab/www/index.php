<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PHP2Shell — Vulnerable Lab</title>
<style>
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 2rem; }
  .container { max-width: 700px; margin: 0 auto; }
  h1 { color: #f85149; font-size: 1.8rem; border-bottom: 1px solid #21262d; padding-bottom: .5rem; }
  .badge { display: inline-block; background: #da3633; color: #fff; padding: 2px 8px; border-radius: 4px; font-size: .75rem; font-weight: 600; margin-bottom: 1rem; }
  table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
  th, td { text-align: left; padding: .5rem .75rem; border-bottom: 1px solid #21262d; }
  th { color: #8b949e; font-weight: 600; width: 35%; }
  td { color: #58a6ff; }
  .warn { background: #161b22; border: 1px solid #da3633; border-radius: 6px; padding: 1rem; margin-top: 1.5rem; font-size: .85rem; color: #f85149; }
</style>
</head>
<body>
<div class="container">
  <h1>PHP2Shell Vulnerable Lab</h1>
  <span class="badge">CVE-2024-4577</span>
  <table>
    <tr><th>PHP Version</th><td><?php echo phpversion(); ?></td></tr>
    <tr><th>SAPI</th><td><?php echo php_sapi_name(); ?></td></tr>
    <tr><th>Server Software</th><td><?php echo $_SERVER['SERVER_SOFTWARE'] ?? 'N/A'; ?></td></tr>
    <tr><th>OS</th><td><?php echo php_uname(); ?></td></tr>
    <tr><th>Document Root</th><td><?php echo $_SERVER['DOCUMENT_ROOT'] ?? 'N/A'; ?></td></tr>
    <tr><th>allow_url_include</th><td><?php echo ini_get('allow_url_include') ? 'On' : 'Off'; ?></td></tr>
  </table>
  <div class="warn">
    This server is intentionally vulnerable to CVE-2024-4577 for educational purposes.
    Do NOT expose it to untrusted networks.
  </div>
</div>
</body>
</html>
