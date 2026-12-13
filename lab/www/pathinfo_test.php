<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>PHP2Shell — PATH_INFO Lab</title>
<style>
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 2rem; }
  .container { max-width: 700px; margin: 0 auto; }
  h1 { color: #d2a8ff; font-size: 1.8rem; border-bottom: 1px solid #21262d; padding-bottom: .5rem; }
  .badge { display: inline-block; background: #8957e5; color: #fff; padding: 2px 8px; border-radius: 4px; font-size: .75rem; font-weight: 600; margin-bottom: 1rem; }
  table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
  th, td { text-align: left; padding: .5rem .75rem; border-bottom: 1px solid #21262d; }
  th { color: #8b949e; font-weight: 600; width: 35%; }
  td { color: #58a6ff; }
  .warn { background: #161b22; border: 1px solid #8957e5; border-radius: 6px; padding: 1rem; margin-top: 1.5rem; font-size: .85rem; color: #d2a8ff; }
</style>
</head>
<body>
<div class="container">
  <h1>PHP2Shell PATH_INFO Lab</h1>
  <span class="badge">CVE-2026-129538</span>
  <table>
    <tr><th>PHP Version</th><td><?php echo phpversion(); ?></td></tr>
    <tr><th>SAPI</th><td><?php echo php_sapi_name(); ?></td></tr>
    <tr><th>cgi.fix_pathinfo</th><td><?php echo ini_get('cgi.fix_pathinfo') ?: '1 (default)'; ?></td></tr>
    <tr><th>PATH_INFO</th><td><?php echo htmlspecialchars($_SERVER['PATH_INFO'] ?? '(empty)'); ?></td></tr>
    <tr><th>PATH_TRANSLATED</th><td><?php echo htmlspecialchars($_SERVER['PATH_TRANSLATED'] ?? '(empty)'); ?></td></tr>
    <tr><th>SCRIPT_FILENAME</th><td><?php echo htmlspecialchars($_SERVER['SCRIPT_FILENAME'] ?? 'N/A'); ?></td></tr>
    <tr><th>SCRIPT_NAME</th><td><?php echo htmlspecialchars($_SERVER['SCRIPT_NAME'] ?? 'N/A'); ?></td></tr>
    <tr><th>REQUEST_URI</th><td><?php echo htmlspecialchars($_SERVER['REQUEST_URI'] ?? 'N/A'); ?></td></tr>
    <tr><th>Server Software</th><td><?php echo htmlspecialchars($_SERVER['SERVER_SOFTWARE'] ?? 'N/A'); ?></td></tr>
    <tr><th>OS</th><td><?php echo php_uname(); ?></td></tr>
  </table>
  <div class="warn">
    This server is intentionally vulnerable to CVE-2026-129538 for educational purposes.
    Do NOT expose it to untrusted networks.
  </div>
</div>
</body>
</html>
