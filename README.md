# Spam Killer Contact Protection – free PrestaShop module

Free anti-spam for the PrestaShop contact form and account sign-up. It blocks bots and fake accounts without a captcha your customers have to solve.

Compatible with PrestaShop 1.7, 8 and 9 · Version 1.3.0 · License AFL-3.0 · Made by [ModuleShops.com](https://www.moduleshops.com/gb/?utm_source=github&utm_medium=readme&utm_campaign=spamkillercontact)

## Features

- Honeypot field that bots fill in and humans never see
- Time trap with a signed token: forms sent too fast are rejected
- Rate limit per IP address
- Blocks messages with links, scripts or your own keyword list
- Blocks disposable e-mail domains (list is editable)
- Optional Cloudflare Turnstile (invisible captcha) – enter your own site key
- Log of blocked and passed messages for the last 30 days

### Account sign-up protection (new in 1.3.0)

Bots often create accounts with other people's e-mail addresses. Every fake account triggers a welcome e-mail to someone who never signed up – they mark it as spam and your mail server ends up on blocklists. Spam Killer stops these sign-ups before the account is saved:

- Random-letter names such as "Qcaca Mptmdyr" are refused. The check uses a small letter model of real first and last names from about 40 countries (built from the MIT-licensed Faker name lists and the public US census surname list) and works offline. Company forms (GmbH, BVBA …) and initials are ignored. Strict / normal / relaxed / off.
- Gmail addresses written with many dots ("j.o.h.n.smith@gmail.com") and your own e-mail patterns (wildcards or regular expressions) are refused
- Honeypot, time trap and a per-IP limit for sign-ups
- Works on the registration page and on the account form in the checkout
- A list of existing accounts without orders that the rules would refuse, with bulk delete (accounts with orders are never listed)
- Customers who are refused see a short message in the shop language (8 languages) asking them to contact you

## Installation

1. Download `spamkillercontact.zip` from the [latest release](../../releases/latest).
2. In your back office open **Modules > Module Manager > Upload a module** and select the zip.
3. Modules > Module Manager > Spam Killer Contact Protection > Configure. The default settings work out of the box.

## Support

This module is free and provided as is. Ask questions in our topic on the [PrestaShop forum](https://forum.prestashop.com/forum/144-free-modules-themes) or open an issue here.

## More modules

ModuleShops.com also makes PrestaShop connectors for **Kaufland, Cdiscount, bol.com and Etsy** – products, offers, stock and orders synced from your PrestaShop back office, with no monthly SaaS fee: [www.moduleshops.com](https://www.moduleshops.com/gb/?utm_source=github&utm_medium=readme&utm_campaign=spamkillercontact).

## License

[Academic Free License 3.0 (AFL-3.0)](LICENSE.md) – © ModuleShops.com
