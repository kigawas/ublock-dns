# ublock-dns

A private DNS-over-HTTPS (DoH) resolver that runs as a Cloudflare Worker and blocks the
domains in uBlock Origin's default filter lists. It fits the Workers free plan and needs
no database.

```
device --HTTPS--> Worker --> listed domain?  yes: answer 0.0.0.0
                                             no:  ask 1.1.1.1, check for CNAME aliases, answer
```

## Deploy

You need Node.js 24 or newer, [pnpm](https://pnpm.io/installation) and a free Cloudflare account.

```sh
pnpm install
pnpm exec cf auth login
```

Make a random token, then deploy with it. The token is part of your resolver's address, and
Git ignores `.prod.vars`.

```sh
node -p "'DNS_TOKEN=' + crypto.randomBytes(16).toString('hex')" > .prod.vars
pnpm run deploy --secrets-file .prod.vars
```

This downloads the lists, compiles them and publishes the Worker. The first time, it may ask
you to pick a `workers.dev` name. Cloudflare keeps the token, so later deploys need only
`pnpm run deploy`. Type `run`: `pnpm deploy` is a different, built-in pnpm command.

Your resolver's address is:

```
https://ublock-dns.<your-subdomain>.workers.dev/<token>/dns-query
```

Treat it like a password: anyone who has it can use your resolver and your daily quota.
To change it, run the same two commands again and update your devices.

To test it, open these in a browser:

- `https://ublock-dns.<your-subdomain>.workers.dev/<token>/check?name=doubleclick.net` should say `"blocked": true`
- `.../<token>/check?name=example.com` should say `"blocked": false`

## Set up devices

**iPhone, iPad, Mac.** Open `https://ublock-dns.<your-subdomain>.workers.dev/<token>/apple.mobileconfig`
in Safari, then install the downloaded profile in Settings. It covers every app on Wi-Fi and
mobile data. It will show as "Not Signed", which is expected for a profile you made yourself.

**Firefox.** Settings > Privacy & Security > DNS over HTTPS > Max Protection > Custom, then paste the address.

**Chrome, Edge, Brave** (desktop and Android). Settings > Privacy and security > Security >
Use secure DNS > custom provider, then paste the address.

**Android, system-wide.** The built-in Private DNS setting takes a DNS-over-TLS hostname, and a
Worker can only serve HTTPS. Use an app that accepts a custom DoH address, such as Intra or RethinkDNS.

**Windows 11, system-wide.** Windows ties a DoH address to an IP address. In an administrator PowerShell:

```powershell
$h  = 'ublock-dns.<your-subdomain>.workers.dev'
$ip = (Resolve-DnsName $h -Type A).IPAddress | Select-Object -First 1
Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate "https://$h/<token>/dns-query" -AllowFallbackToUdp $False -AutoUpgrade $True
Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ServerAddresses $ip
```

Undo with `Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ResetServerAddresses`. If Cloudflare
ever moves the Worker to another IP address, run it again. The browser setting above is simpler.

**Router.** Any router that accepts a custom DoH address works. All devices then share one daily quota.

## Keep the lists fresh

The lists are compiled into the Worker, so updating them means deploying again.
`.github/workflows/ci.yml` does that every day:

1. Deploy once from your computer, as above. The workflow fails until the Worker has its `DNS_TOKEN`.
2. In Cloudflare, create an API token from the **Edit Cloudflare Workers** template.
3. Create a **private** GitHub repository. In its Settings > Secrets and variables > Actions, add
   `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`.
4. Push this folder to its `main` branch.

Change the Worker's settings in `cloudflare.config.ts`, not in the Cloudflare dashboard. After a
dashboard edit, the workflow can stop with "Aborting the upload operation because of conflicts".
Run `pnpm run deploy` on your computer and accept the prompt to clear it.

If a download fails, a list shrinks suspiciously, or a list would block a site in `neverBlock`,
the build stops and the version you already have stays live.

## Adjust what is blocked

| To do this                    | Edit                                | Then              |
| ----------------------------- | ----------------------------------- | ----------------- |
| Unblock a domain              | `my-allow.txt`                      | `pnpm run deploy` |
| Block another domain          | `my-block.txt`                      | `pnpm run deploy` |
| Add a list, or a regional one | `lists.json` > `lists`              | `pnpm run deploy` |
| Block more aggressively       | `lists.json` > `options`            | `pnpm run deploy` |
| Use another upstream resolver | `cloudflare.config.ts` > `UPSTREAM` | `pnpm run deploy` |

uBlock Origin's own lists come from the [`filters/`](https://github.com/uBlockOrigin/uAssets/tree/master/filters)
folder of its uAssets repository. EasyList, EasyPrivacy, the malicious URL list and Peter Lowe's
list are published elsewhere, and supply most of the blocked domains.

If a site breaks, open `/<token>/check?name=<host>` to see which rule is responsible. Devices
remember a blocked answer for 10 minutes.

### The two switches in `options`

- `thirdPartyRules`: rules that uBlock Origin applies only when another site loads the domain.
- `popupRules`: rules that uBlock Origin applies only to pop-ups.

DNS cannot tell those situations apart from you opening the site yourself, so turning these on
blocks the domains everywhere, including sites you may want, such as `newrelic.com` and
`ahrefs.com`. Both are off, so the resolver blocks only what uBlock Origin blocks outright.

## What DNS cannot block

DNS sees hostnames, never URLs or page content. Rules for URL paths, page elements, scripts and
single sites are skipped (the build prints how many). In practice:

- Ads served from the same hosts as the content, such as YouTube's, still appear.
- Empty ad frames may stay visible.
- Exceptions that uBlock Origin makes for one site do not apply, so an occasional site may need `my-allow.txt`.

Keep uBlock Origin in your browser, and use this for apps and devices that cannot run it.

## Limits and privacy

- The Workers free plan allows 100,000 requests a day, reset at midnight UTC. Past that, lookups
  **fail** until the reset, and a device that depends on this resolver appears offline. Watch the
  request count in the Cloudflare dashboard for the first few days.
- Request logging is off in `cloudflare.config.ts`, and the code never logs names. Cloudflare still runs
  both the Worker and the default upstream resolver.

## Develop

```sh
echo "DNS_TOKEN=test" > .dev.vars
pnpm run build && pnpm run dev     # then open http://localhost:5173/test/check?name=doubleclick.net
pnpm test
pnpm run typecheck
```

`pnpm run build` compiles the lists. `cf dev` and `cf deploy` bundle the Worker with Vite. Node.js
runs the scripts and tests as TypeScript directly, so they have no build step.

| File                     | Purpose                                                    |
| ------------------------ | ---------------------------------------------------------- |
| `cloudflare.config.ts`   | Worker name, settings and variables                        |
| `scripts/parse-rules.ts` | Converts filter syntax to domain rules                     |
| `scripts/build-lists.ts` | Downloads the lists, applies safety checks, writes `dist/` |
| `src/index.ts`           | Routes, token check, DoH handling                          |
| `src/blocklist.ts`       | Binary search over the compiled list                       |
| `src/dns.ts`             | DNS message parsing and answers                            |
| `src/apple-profile.ts`   | Apple configuration profile                                |
