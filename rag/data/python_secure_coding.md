---
source: Python secure coding guide (CodeGuardian summary of OWASP Cheat Sheets and Python docs)
url: https://cheatsheetseries.owasp.org/
topic: secure-coding
language: python
---

# Python secure coding practices

## Building SQL queries safely in Python
<!-- cwe_id: CWE-89; owasp_id: A03:2021; url: https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html -->
Always pass user values as query parameters, never by formatting them into the SQL string. With the DB-API
the placeholder depends on the driver: `?` for sqlite3, `%s` for psycopg and MySQL drivers — but the value
goes in the second argument: `cursor.execute("SELECT * FROM users WHERE name = %s", (name,))`.
Note that `%s` inside the string combined with the `%` operator is still injection; only the two-argument
form is safe. Identifiers (table or column names, ORDER BY) cannot be parameterised: map them through an
allow-list dictionary. ORMs such as SQLAlchemy are safe when you use their query API; `text()` with
f-strings is not — use bound parameters (`text("... WHERE id = :id")`, `{"id": user_id}`).

## Running external commands with subprocess
<!-- cwe_id: CWE-78, CWE-77; owasp_id: A03:2021; url: https://docs.python.org/3/library/subprocess.html#security-considerations -->
Use `subprocess.run(["tar", "-czf", out, directory], check=True)` with a list of arguments and the default
`shell=False`; the arguments are then passed directly to the program and shell metacharacters have no
effect. Avoid `os.system`, `os.popen` and `shell=True`. If a shell is truly needed, quote each value with
`shlex.quote` and validate it first. Prefix user-supplied arguments with `--` where the program supports
it, so a value starting with `-` cannot be read as an option. Set `check=True` so failures are not ignored,
and a `timeout` so a hung process cannot block the service.

## Deserialisation: pickle, YAML and JSON
<!-- cwe_id: CWE-502; owasp_id: A08:2021; url: https://docs.python.org/3/library/pickle.html -->
The Python documentation warns that `pickle` is not secure: unpickling data can execute arbitrary code.
Only unpickle data you produced and protected (for example signed with HMAC). For data from users, cookies,
caches shared with other systems or message queues, use `json`. For YAML use `yaml.safe_load` (or
`yaml.load(data, Loader=yaml.SafeLoader)`); plain `yaml.load` and `full_load` on older PyYAML versions can
construct arbitrary Python objects.

## Secrets and configuration
<!-- cwe_id: CWE-798, CWE-259; owasp_id: A07:2021; url: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html -->
Never commit API keys, tokens, passwords or connection strings. On Azure, prefer managed identity with
`DefaultAzureCredential` so no secret exists at all; otherwise read secrets from Azure Key Vault at
startup. For local development use environment variables or a `.env` file that is listed in `.gitignore`.
If a secret was ever committed, rotate it: removing it from the latest commit does not remove it from history.

## Password hashing and cryptography
<!-- cwe_id: CWE-327, CWE-916; owasp_id: A02:2021; url: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html -->
Store passwords with Argon2id (`argon2-cffi`), bcrypt, scrypt, or `hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000)`
with a random per-user salt. Never use MD5, SHA-1 or a single SHA-256 round for passwords. For encryption,
use the `cryptography` package (Fernet or AES-GCM) rather than implementing primitives. Compare secrets with
`hmac.compare_digest` to avoid timing attacks.

## Random values for security
<!-- cwe_id: CWE-330, CWE-338; owasp_id: A02:2021; url: https://docs.python.org/3/library/secrets.html -->
The `random` module is designed for modelling and simulation, not security. Generate tokens, reset codes and
session identifiers with `secrets.token_urlsafe(32)`, `secrets.token_hex`, or `secrets.randbelow(10**6)` for
numeric one-time codes.

## File paths and uploads
<!-- cwe_id: CWE-22; owasp_id: A01:2021; url: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html -->
Resolve user-influenced paths and verify containment: `p = (BASE / name).resolve()` then
`p.is_relative_to(BASE.resolve())`. Reject absolute paths and `..`. For uploads, generate the stored file
name yourself, restrict extensions and size, and store files outside the web root.

## Resource handling
<!-- cwe_id: CWE-772, CWE-775; url: https://docs.python.org/3/reference/compound_stmts.html#the-with-statement -->
Open files, sockets and database connections with `with` so they are closed even when an exception is
raised: `with open(path, encoding="utf-8") as f:` and `with contextlib.closing(sqlite3.connect(db)) as conn:`.
Note that `with sqlite3.connect(...)` alone manages transactions, not closing.

## Error handling and logging
<!-- cwe_id: CWE-396, CWE-390, CWE-532; owasp_id: A09:2021; url: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html -->
Catch specific exceptions; never use a bare `except:`; do not silently `pass`. Log the error with context
using `logger.exception` and re-raise or return a clear error. Never log passwords, tokens, keys or full
request bodies that may contain personal data; mask them first. Show users a generic message, not a stack trace.

## Outbound HTTP requests
<!-- cwe_id: CWE-918, CWE-295; owasp_id: A10:2021; url: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html -->
Always set a timeout (`requests.get(url, timeout=10)`), keep TLS verification on (never `verify=False`),
and if the URL comes from a user, validate scheme and host against an allow-list and block internal
address ranges to prevent SSRF.

## Parsing XML
<!-- cwe_id: CWE-611; owasp_id: A05:2021; url: https://docs.python.org/3/library/xml.html#xml-vulnerabilities -->
The standard library XML modules are not safe against maliciously constructed data. Use `defusedxml`
(`defusedxml.ElementTree.fromstring`) for any XML that does not come from a trusted source.

## Dependency management
<!-- cwe_id: CWE-1395, CWE-1104; owasp_id: A06:2021; url: https://pypi.org/project/pip-audit/ -->
Pin every dependency to an exact version (`package==1.2.3`), ideally with hashes, and audit the list with
`pip-audit` in CI. Upgrade promptly when an advisory publishes a fixed version, and remove packages that are
no longer used.
