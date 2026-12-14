---
source: JavaScript/Node.js secure coding guide (CodeGuardian summary of OWASP Cheat Sheets)
url: https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html
topic: secure-coding
language: javascript
---

# JavaScript and Node.js secure coding practices

## SQL queries in Node.js
<!-- cwe_id: CWE-89; owasp_id: A03:2021 -->
Use placeholders provided by the driver: `pool.query("SELECT * FROM users WHERE id = $1", [id])` for pg,
`connection.execute("... WHERE id = ?", [id])` for mysql2. Template literals such as
`` `SELECT * FROM users WHERE id = ${id}` `` passed to `query` are injectable.

## Child processes
<!-- cwe_id: CWE-78; owasp_id: A03:2021 -->
`child_process.exec` runs a shell; with user input it allows command injection. Use `execFile` or `spawn`
with an argument array and `shell: false`, and validate inputs against an allow-list.

## eval and dynamic code
<!-- cwe_id: CWE-94, CWE-95; owasp_id: A03:2021 -->
Avoid `eval`, `new Function`, `setTimeout` with a string, and `vm` for untrusted input. Parse data with
`JSON.parse`.

## Cross-site scripting in the browser
<!-- cwe_id: CWE-79; owasp_id: A03:2021 -->
Do not assign untrusted data to `innerHTML`, `outerHTML` or `document.write`; use `textContent` or a
framework's escaping. Sanitise HTML that must be rendered with a library such as DOMPurify, and set a
Content Security Policy.

## Prototype pollution
<!-- cwe_id: CWE-1321 -->
Recursive merge or assignment of user-controlled objects can set `__proto__` or `constructor.prototype`
and change behaviour for every object. Use `Object.create(null)` maps, block those keys, and keep
libraries such as lodash up to date.

## Secrets in JavaScript projects
<!-- cwe_id: CWE-798; owasp_id: A07:2021 -->
Never commit keys in source, `.env` files or front-end bundles; anything shipped to the browser is public.
Load server secrets from environment variables or a secret store and scan commits with Gitleaks.
