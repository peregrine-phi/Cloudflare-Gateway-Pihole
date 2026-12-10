**[English](README.md)** | **[Việt Nam](docs/vi.md)**

# Schedule

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/luxysiv/cloudflare-gateway-pihole-trigger)

| Variable | Description | Example |
| :--- | :--- | :--- |
| `GITHUB_TOKEN` | Your GitHub Personal Access Token (Need Workflow permission and no expiration) | `ghp_xxxxxxxxxxxx` |
| `GITHUB_USER` | Your GitHub username | `luxysiv` |
| `GITHUB_REPO` | The name of your repository | `Cloudflare-Gateway-Pihole` |
| `WORKFLOW_ID` | The filename of your workflow | `main.yml` |

* Opt for a private repository when deploying.

* Once deployment is complete, you may remove the cloned repository.

# New update 

* Major update, you can run cron every hour, no need to worry about losing blocking effect, no damage to Cloudflare Gateway server 

* You must delete the lists of other scripts.

* Cloudflare Gateway's free plan commonly allows up to **300 lists × 1,000 entries** (about **300k domains**; the official account-limits docs list 100 on older pages — verify against your account and adjust `MAX_GATEWAY_LISTS` / `MAX_GATEWAY_DOMAINS` if needed). The script counts Block + Allow + any existing non-managed lists in your account before uploading and stops if limits are exceeded.
* The Allow rule uses exact hostname matching (`dns.fqdn in $<LIST>`) by default (`ALLOW_MATCH_MODE=fqdn`), or domain + subdomain matching when `ALLOW_MATCH_MODE=domains`.
* Optional: set `ENABLE_SNI_FILTER=true` (Actions variable or env) to also create L4 SNI Block + Allow rules (`filters: ["l4"]`, `net.sni.domains` / `net.sni.host`). Requires the Cloudflare WARP client with Gateway TCP proxy enabled (note: standard ECH / fallback TCP/UDP 53 considerations apply).

* To add a separate white list inviting visit [Cloudflare-Gateway-Allow](https://github.com/luxysiv/Cloudflare-Gateway-Allow)

# Pihole styled, but using Cloudflare Gateway
`For Devs, Ops, and everyone who hates Ads.`

Create your ad blocklist using Cloudflare Gateway.

### Credit goes there
---

> Thanks a lot to [@nhubaotruong](https://github.com/nhubaotruong) for his contributions.

> Readme by [@minlaxz](https://github.com/minlaxz).

>> Added dynamic domain filter (whitelist and blacklist) idea (please check `ini` files, as you may also need to modify those).
>>> Added dynamic domain filter (whitelist and blacklist) to Actions variables (please check [dynamic_blacklist.txt](./lists/dynamic_blacklist.txt) and [dynamic_whitelist.txt](./lists/dynamic_whitelist.txt). to know examples to add `Value*`).Use `DYNAMIC_BLACKLIST` and `DYNAMIC_WHITELIST` for `Name*` in Actions variables 

### Supported styles
---
* Two kinds of lists in ini files: white list [whitelist.ini](./lists/whitelist.ini) and block list [adlist.ini](./lists/adlist.ini).

```ini
https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
```
or
```ini
[Ad-Urls]
Adguard = https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
```

### Custom URLs
---
* Add to file:
  > White list [whitelist.ini](./lists/whitelist.ini) and block list [adlist.ini](./lists/adlist.ini).

* Add to GitHub Action variables:
  > `Name*`
  >> `ADLIST_URLS` or `WHITELIST_URLS`.

  > `Value*` `URLs list`
  >> Example:
  ```text
  https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
  https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt
  ```

* You should add your ad list and whitelist to Action variables. If you update your fork, your custom list will not be lost.


### How to set this up?
---
1. Fork this repository to your account.
2. Grab your **Cloudflare Account ID** (found after `https://dash.cloudflare.com/`) from ➞ https://dash.cloudflare.com/?to=/:account/workers.
3. Create your **API Token** from ➞ https://dash.cloudflare.com/profile/api-tokens with 1 permission:
   1. `Account.Zero Trust : Edit`

4. Add **Repository Secrets** to your forked repository:
`➞ https://github.com/<username>/<forked-repository>/settings/secrets/actions`
   1. Set **Cloudflare Account ID** to `CF_IDENTIFIER`.
   2. Set **API Token** to `CF_API_TOKEN`.

### How to set up using Termux?
---

To use this tool on the **GOAT** [Termux](https://github.com/termux/termux-app/releases/latest), follow the steps below. If you are already familiar with setting up Python and the basics, you can skip this section.

#### Method 1:

1. Open Termux and run the following commands one by one:

```sh
yes | pkg upgrade
yes | pkg install python-pip
yes | pkg install git
# Clone your forked repo #
git clone https://github.com/<username>/<repo-name>.git
```

2. Navigate to the cloned repository folder:

```sh
cd <repo-name>
```

3. Copy `.env.example` to `.env` and fill in your credentials (required for local runs):

```sh
cp .env.example .env
nano .env
```

After editing, press `CTRL + X`, then `Y`, and `ENTER` to save the file.

4. Run the command to upload (update) your DNS list:

```sh
python -m cloudflare_gateway run
```

> Legacy `python -m src run` / `python -m src leave` commands are also retained as a compatibility wrapper.

5. Run the command to delete your DNS list:

```sh
python -m cloudflare_gateway leave
```

#### Method 2:

1. Download the ZIP file of the repository from the 'Code' button on the GitHub page and select 'Download ZIP'.

2. Unzip the downloaded file.

3. Copy `.env.example` to `.env`, then edit the values in `.env` and `adlist.ini` etc...

4. Open Termux and enter the following commands to set up Python and necessary tools:

```sh
yes | pkg upgrade
yes | pkg install python-pip
termux-setup-storage
```

5. Allow Termux to access storage.

6. Navigate to the folder containing the unzipped source code:

```sh
cd storage/downloads/Cloudflare-Gateway-Pihole-main
```

7. Run the command to upload (update) your DNS list:

```sh
python -m cloudflare_gateway run
```
8. Run the command to delete your DNS list:

```sh
python -m cloudflare_gateway leave
```


If you encounter issues during setup, you can refer to [termux-change-repo](https://wiki.termux.com/wiki/Package_Management) for changing Termux repositories.

### Note
---
* The **limit** of `Cloudflare Gateway Zero Trust` on the free plan commonly reaches **300 lists × 1,000 entries** (about **300k domains**; older Cloudflare docs mention 100 — verify against your account). The script validates `MAX_GATEWAY_DOMAINS` (default `300000`), `MAX_GATEWAY_LISTS` (default `300`), and `GATEWAY_LIST_CAPACITY` (default `1000`) including Block, Allow, and other account lists before uploading.
* Set `ALLOW_MATCH_MODE=domains` if you want Allow rules to match subdomains as well (`any(dns.domains[*] in $LIST)`); the default `fqdn` matches exact hostnames only (`dns.fqdn in $LIST`).

* If you have uploaded lists using another script, you should delete them using the delete feature of the uploaded script or delete them manually.

* I have updated the feature to delete lists when you no longer want to use the script. Go to [main.yml](.github/workflows/main.yml) as follows:

```yml
      - name: Cloudflare Gateway Zero Trust
        run: python -m cloudflare_gateway leave
```

Note from [@minlaxz](https://github.com/minlaxz):
1. Domain list style: I personally preferred the second one in blacklist styles, which is more readable and concise.
2. Dynamic domain list: You can also update your dynamic (fluid) whitelist and blacklist using [dynamic_blacklist.txt](./lists/dynamic_blacklist.txt) and [dynamic_whitelist.txt](./lists/dynamic_whitelist.txt).
3. Deprecated using `.env`: Setting sensitive information inside a public repository is considered too dangerous, since any unwanted person could easily steal your Cloudflare credentials from that `.env` file.

🥂🥂 Cheers! 🍻🍻
===
