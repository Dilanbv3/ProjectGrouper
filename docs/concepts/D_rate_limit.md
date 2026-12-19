# Concept D: Login rate limiting (backup concept)

## 1. What threat does it stop (STRIDE letter)?

**S, Spoofing.** An attacker guesses a user's password by trying many passwords quickly (brute force or a password list), then logs in as that user.

## 2. How does it work?

*(Draft. Rewrite this in your own words.)*

Flask-Limiter counts how many times each IP address has POSTed to `/login` in the last minute. The first 5 attempts are handled normally. From the 6th attempt within the same minute, the app answers **429 Too Many Requests** without checking the password at all. Once the minute has passed, the IP can try again. That cuts an attacker down from thousands of guesses a minute to 5. The counters are kept in memory (`memory://`), which is enough for one local server process. Only POSTs are limited, so loading the login page is never blocked.

## 3. Where is it in the code?

- `app.py:155-157`: `Limiter(get_remote_address, app=app)` keys the counter on the client's IP address
- `app.py:221-222`: `@limiter.limit("5 per minute", methods=["POST"])` on `/login`
- `app.py:187-193`: 429 shows the generic error page ("Too many attempts...")
- `config.py:47-48`: `RATELIMIT_ENABLED` switch and `RATELIMIT_STORAGE_URI = "memory://"`, both read by Flask-Limiter

## 4. How was it tested?

**Automated** (`tests/test_concept_ratelimit.py`):
- `test_ratelimit_OFF_attack_works`: with `RATELIMIT_ENABLED=False`, 6 wrong logins all get 401, so guessing can go on forever.
- `test_ratelimit_ON_attack_blocked`: the first 5 get 401 and the 6th gets **429**.

**Manual demo** (`docs/DEMO_SCRIPT.md`, Concept D): enter a wrong password for alice 6 times. With the switch OFF every attempt says "Invalid username or password". With it ON, the 6th shows "Error 429".

## 5. What can it NOT stop?

- **Attacks spread across many IP addresses** (a botnet). Each IP stays under 5 per minute.
- **Slow guessing under the limit.** 5 guesses a minute is still 7,200 a day, so weak passwords can still be found eventually.
- **Locking out real users behind a shared IP** (a university or office network). One person's typing mistakes, or an attacker, can block everyone on that IP for a minute.
