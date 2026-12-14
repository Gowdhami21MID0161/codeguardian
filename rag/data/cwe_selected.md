---
source: MITRE CWE (selected entries)
url: https://cwe.mitre.org/
topic: cwe
language: any
---

# Selected CWE weaknesses — descriptions, examples and mitigations

## CWE-89 SQL Injection
<!-- cwe_id: CWE-89; owasp_id: A03:2021; severity_hint: critical; url: https://cwe.mitre.org/data/definitions/89.html -->
Improper neutralisation of special elements in an SQL command. The program builds a query from
user-controllable input without separating code from data, so input such as `' OR '1'='1` changes the
query's meaning. Typical Python forms: `"... WHERE name = '%s'" % name`, f-strings or `+` concatenation
passed to `cursor.execute`, and dynamic `ORDER BY` columns.
Mitigation: parameterised queries with placeholders and a parameter tuple; allow-list identifiers such as
column names for ORDER BY; least-privilege database accounts. Severity hint: critical when the input
reaches the query from a request, form, file or other external source.

## CWE-78 OS Command Injection
<!-- cwe_id: CWE-78, CWE-77; owasp_id: A03:2021; severity_hint: critical; url: https://cwe.mitre.org/data/definitions/78.html -->
The program builds an operating-system command from external input without neutralising shell
metacharacters such as `;`, `|`, `&&` or `$()`. In Python this appears as `os.system("ping " + host)`,
`subprocess.run(cmd, shell=True)` with a formatted string, `os.popen`, or `commands` with user data.
Mitigation: avoid the shell; call `subprocess.run([...], shell=False)` with an argument list; validate input
against a strict allow-list (for example a hostname regex); prefer library functions over shelling out.
Severity hint: critical, because it usually leads to remote code execution.

## CWE-94 Code Injection
<!-- cwe_id: CWE-94, CWE-95; owasp_id: A03:2021; severity_hint: critical; url: https://cwe.mitre.org/data/definitions/94.html -->
The program constructs code from external input and executes it: `eval(request.args["expr"])`, `exec`,
`compile`, or template engines rendering user-controlled templates. The attacker gains arbitrary code
execution with the application's privileges.
Mitigation: never evaluate input as code; use `ast.literal_eval` for literals, `json` for data, and a safe
expression parser for formulas; render only trusted templates. Severity hint: critical.

## CWE-502 Deserialization of Untrusted Data
<!-- cwe_id: CWE-502; owasp_id: A08:2021; severity_hint: critical; url: https://cwe.mitre.org/data/definitions/502.html -->
Deserialising attacker-controlled bytes with a format that can construct arbitrary objects allows code
execution during loading. In Python, `pickle.loads`, `pickle.load`, `shelve`, `marshal`, `jsonpickle`, and
`yaml.load` without a safe loader are dangerous when the data comes from cookies, requests, queues,
uploaded files or any other external source.
Mitigation: use JSON for data exchange; use `yaml.safe_load`; if objects must be serialised, sign the data
(HMAC) and verify before loading. Severity hint: critical for pickle on external data; major for unsafe YAML.

## CWE-798 Use of Hard-coded Credentials
<!-- cwe_id: CWE-798; owasp_id: A07:2021; severity_hint: critical; url: https://cwe.mitre.org/data/definitions/798.html -->
Credentials such as API keys, cloud access keys, tokens or passwords are embedded in source code or
configuration committed to the repository. Anyone with read access to the code, its history or a built
image can use them, and they cannot be rotated without a code change.
Mitigation: remove the secret, rotate it immediately (it must be treated as compromised), and load
credentials at runtime from a secret store such as Azure Key Vault or use managed identity so no secret is
needed; add secret scanning (Gitleaks) to pre-commit and CI. Severity hint: critical.

## CWE-259 Use of Hard-coded Password
<!-- cwe_id: CWE-259; owasp_id: A07:2021; severity_hint: major; url: https://cwe.mitre.org/data/definitions/259.html -->
A specific case of hard-coded credentials where a password literal is assigned in code, for example
`DB_PASSWORD = "..."` or a default admin password. Static analysers flag string literals assigned to names
such as password, secret or token; some are false positives (for example `token_type = "bearer"`), so
confirm the value is a real credential.
Mitigation: read passwords from Key Vault or environment variables; never ship default passwords.

## CWE-327 Use of a Broken or Risky Cryptographic Algorithm
<!-- cwe_id: CWE-327, CWE-328; owasp_id: A02:2021; severity_hint: major; url: https://cwe.mitre.org/data/definitions/327.html -->
Using algorithms known to be weak — MD5, SHA-1 for signatures, DES, RC4, ECB mode — lets attackers forge,
collide or decrypt. `hashlib.md5(...)` is acceptable only for non-security checksums and should then be
called with `usedforsecurity=False`.
Mitigation: SHA-256 or better for integrity, AES-GCM for encryption, and vetted libraries such as
`cryptography`. Severity hint: major.

## CWE-916 Password Hash With Insufficient Computational Effort
<!-- cwe_id: CWE-916, CWE-759; owasp_id: A02:2021; severity_hint: major; url: https://cwe.mitre.org/data/definitions/916.html -->
Passwords hashed with a fast, unsalted function (MD5, SHA-1, plain SHA-256) can be cracked quickly with
GPUs or rainbow tables once the database leaks.
Mitigation: use a slow, salted password hashing function: Argon2id, bcrypt, scrypt, or PBKDF2-HMAC with a
high iteration count (for example via `passlib`, `bcrypt`, or `hashlib.pbkdf2_hmac`). Severity hint: major.

## CWE-330 Use of Insufficiently Random Values
<!-- cwe_id: CWE-330, CWE-338; owasp_id: A02:2021; severity_hint: major; url: https://cwe.mitre.org/data/definitions/330.html -->
Security-sensitive values — session ids, password-reset tokens, API keys, one-time codes — generated with
a predictable pseudo-random generator such as Python's `random` module can be guessed.
Mitigation: use the `secrets` module (`secrets.token_urlsafe(32)`, `secrets.randbelow`). Using `random`
for simulations or shuffling non-sensitive data is fine, so check what the value is used for.
Severity hint: major for tokens and credentials; info otherwise.

## CWE-22 Path Traversal
<!-- cwe_id: CWE-22; owasp_id: A01:2021; severity_hint: major; url: https://cwe.mitre.org/data/definitions/22.html -->
A file path built from user input such as `open(os.path.join(BASE, filename))` lets `../` sequences or
absolute paths escape the intended directory and read or overwrite arbitrary files.
Mitigation: resolve the final path (`Path(...).resolve()`) and confirm it is inside the allowed base
directory; reject absolute paths and `..`; use generated file names instead of user-supplied ones.

## CWE-611 XML External Entity (XXE)
<!-- cwe_id: CWE-611; owasp_id: A05:2021; severity_hint: major; url: https://cwe.mitre.org/data/definitions/611.html -->
XML parsers that resolve external entities can be made to read local files or make network requests.
Python's `xml.etree`, `xml.dom.minidom`, `xml.sax` and `lxml` with default settings are risky for untrusted XML.
Mitigation: parse untrusted XML with `defusedxml`, or disable DTDs and entity resolution in the parser.

## CWE-918 Server-Side Request Forgery
<!-- cwe_id: CWE-918; owasp_id: A10:2021; severity_hint: major; url: https://cwe.mitre.org/data/definitions/918.html -->
The server fetches a URL supplied by the user (`requests.get(request.args["url"])`), letting attackers reach
internal services or cloud metadata endpoints.
Mitigation: allow-list schemes and hosts, block private, loopback and link-local ranges after DNS
resolution, and disable automatic redirects.

## CWE-1395 Dependency on Vulnerable Third-Party Component
<!-- cwe_id: CWE-1395, CWE-1104; owasp_id: A06:2021; severity_hint: major; url: https://cwe.mitre.org/data/definitions/1395.html -->
The product depends on a library version with a publicly known vulnerability (CVE or PYSEC advisory),
for example an old PyYAML that allows code execution in `full_load`.
Mitigation: upgrade to the fixed version reported by the advisory, pin it, and scan dependencies in CI.
Severity hint: major when a fixed version exists.

## CWE-489 Active Debug Code
<!-- cwe_id: CWE-489; owasp_id: A05:2021; severity_hint: minor; url: https://cwe.mitre.org/data/definitions/489.html -->
Debug features left enabled — `DEBUG = True`, Flask `app.run(debug=True)`, interactive debuggers — can expose
stack traces, configuration and sometimes a remote console.
Mitigation: drive debug settings from environment configuration and keep them off in production.

## CWE-476 NULL Pointer Dereference
<!-- cwe_id: CWE-476; severity_hint: major; url: https://cwe.mitre.org/data/definitions/476.html -->
In Python this appears as using a value that may be `None`: indexing the result of `cursor.fetchone()`,
calling a method on the result of `dict.get()` or `re.match()` without checking it. It raises
`TypeError` or `AttributeError` at runtime, usually on the "not found" path.
Mitigation: check for `None` and handle the missing case explicitly (return early, raise a domain error).

## CWE-193 Off-by-one Error
<!-- cwe_id: CWE-193; severity_hint: major; url: https://cwe.mitre.org/data/definitions/193.html -->
A boundary is calculated one too high or low: slices like `rows[start:end + 1]` that return one extra item,
`range(len(x) + 1)`, or `<=` instead of `<` in loops. Pagination and buffer code are common places.
Mitigation: use half-open ranges consistently, test boundary values (first page, last page, empty list).

## CWE-772 Missing Release of Resource after Effective Lifetime
<!-- cwe_id: CWE-772, CWE-775, CWE-404; severity_hint: minor; url: https://cwe.mitre.org/data/definitions/772.html -->
Files, sockets, database connections or locks are acquired but not released on every path, for example
`f = open(path)` without `close()`, or a connection not closed when an exception occurs. Under load this
exhausts file handles or connection pools.
Mitigation: use context managers (`with open(...)`, `with closing(conn)`) or `try/finally`.

## CWE-396 and CWE-390 Improper Exception Handling
<!-- cwe_id: CWE-396, CWE-390, CWE-703; severity_hint: minor; url: https://cwe.mitre.org/data/definitions/396.html -->
Catching overly broad exceptions (`except:` or `except Exception:`) and then ignoring them (`pass`, returning
an empty value) hides real failures, makes debugging hard and can leave the system in an inconsistent state.
A bare `except:` also swallows `KeyboardInterrupt` and `SystemExit`.
Mitigation: catch the specific exceptions you expect, log them with context, and re-raise or return an
explicit error.
