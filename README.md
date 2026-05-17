# InjectDAP

A command-line LDAP blind injection tool written in Go, designed for authorised penetration testing and CTF challenges.

---

## What it does

InjectDAP automates blind LDAP injection to recover credentials from a vulnerable login endpoint. It works by:

1. Fetching the target page and extracting the `Next-Action` token required by the form
2. **Pruning the charset** — concurrently probing which characters actually appear in the password using `*<char>*` wildcards, discarding the rest
3. **Brute-forcing character by character** — extending a known prefix with `<prefix><char>*` until the full password is recovered

A 303 redirect from the server is used as the success signal.

---

## Requirements

- Go 1.21 or later
- An authorised target with a vulnerable LDAP login endpoint

---

## Installation

```bash
git clone https://github.com/your-username/injectdap.git
cd injectdap
go build -o injectdap .
```

---

## Usage

```bash
./injectdap
```

You will be prompted for:

| Prompt | Description | Default |
|---|---|---|
| Target URL | Full URL of the login page | — |
| Username | LDAP username to inject against | `gitea_temp_principal` |
| Custom charset | Leave blank to use the built-in charset | a-z, A-Z, 0-9, specials |

### Example

```
Target URL: http://10.10.11.24/login
Username [gitea_temp_principal]:
Custom charset (leave blank for default):

[*] Fetching Next-Action token...
[+] Next-Action token retrieved: 3a9f1c...
[*] Pruning charset (70 chars, 8 workers)...
[+] Pruned charset (12 chars): acdefgimnost
[*] Starting brute-force...
[>] Current: a
[>] Current: ad
[>] Current: adm
[+] Password recovered: admin1234
```

---

## Configuration

Defaults can be changed in `DefaultConfig()` inside `ldap_injector.go`:

| Setting | Default | Description |
|---|---|---|
| `Concurrency` | `8` | Parallel workers during charset pruning |
| `Delay` | `30ms` | Delay between requests (avoids rate limiting) |
| `Timeout` | `10s` | HTTP client timeout per request |

---

## Disclaimer

This tool is intended for **authorised security testing only** — CTF platforms, lab environments, and systems you have explicit permission to test. Running it against systems without authorisation is illegal. The authors take no responsibility for misuse.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
