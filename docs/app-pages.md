# App pages

Status: works against the fake Dabao in Chromium (2026-12-10): Dice, Blackjack and Passwords are
pages now; a hostile page stays in its frame; another browser finds a kept app's page by its link,
else an index (`tiffin-web` `e2e/pages.spec.ts`). Dice's page on the board. IPFS: the gateway
mapping is tested; ipfs.io and dweb.link allow browsers, but rate-limit busy addresses (429).

An app can bring its own page for the web app: one HTML file, `page.html`, in its package. The web
app shows it in a sandboxed frame under the app's name, and the page reaches the Dabao only through
a small API that sends requests to **its own app**. Any developer can use it; Tiffin's Dice,
Blackjack and Passwords use nothing else.

It fills the gap between a declared computer side (`cli`, `screen`, adapters:
`docs/app-commands.md`), which runs no developer code but can't check a signature or draw a card,
and a program of the developer's own.

## In the package

```toml
[package.metadata.tiffin]
page = "page.html"   # next to Cargo.toml
page-url = "https://raw.githubusercontent.com/you/app/{ref}/page.html"   # optional
```

`cargo tiffin build` puts the file in the `.tfn` as `page.html` and names it in `host.json`:

```json
"page": {"sha512": "<128 hex digits>", "bytes": 10177, "url": "https://raw.githubusercontent.com/you/app/v1.2.0/page.html"}
```

`host.json` is signed (`host.sig`, `package.sig`), so the page is the developer's through its hash.
`page.html` is UTF-8, at most 512 KiB. Installers (the CLI, the web app, `cargo tiffin`) refuse a
package whose `page.html` and `host.json` don't match, or that has one without the other. Older
readers ignore both.

The Dabao keeps only `host.json` with a kept app (8 KiB), not the page. A browser looks for the
page with that hash, in this order:

1. its own copy, from an install or a `.tfn` opened there;
2. the link (`url`): `https://…` on a site that lets browsers download (raw.githubusercontent.com,
   GitHub Pages; not GitHub release assets), or `ipfs://CID[/path]` through public gateways
   (ipfs.io, dweb.link);
3. an app index that lists the package (only its newest version);
4. otherwise the app's screen asks for its `.tfn`.

The hash decides, so a link is only transport: a changed file, a wrong gateway answer or a moved
link just isn't shown. Give a link that never changes: a release tag (`{ref}`, filled from
`cargo tiffin build --ref REF`, else `--tag`; without either the package has no link),
`{version}`, or an IPFS CID. Tiffin's own apps link to their page at the release tag in
tiffin-apps; that works once the repository is public.

An app loaded into RAM from another computer has no `host.json` on the Dabao, so other browsers
don't know its page (nor its commands).

## In the page

The web app adds three things to the head of the page before anything of the page's own: a content
policy, Tiffin's styles, and `window.tiffin`:

```js
tiffin.app        // {id, identity, title, version, unlocked}; unlocked: seconds left in a touch window
await tiffin.request(bytes)                      // a Uint8Array to the app, its answer back
await tiffin.request(bytes, {touch: "Show GitHub"})  // the same; Tiffin says "Touch PB1" meanwhile
await tiffin.copy(text)                          // to the clipboard, and Tiffin says "Copied"
tiffin.onapp((app) => ...)                       // the app's state changed (a touch window opened)
```

- A request goes to the page's own app, by app id and identity: the web app names the target,
  never the page. 2048 bytes at most, 8 at once. The touch text is a line of up to 60 characters,
  shown after the app's title in Tiffin's own prompt, outside the frame; with a touch window open
  there is no prompt.
- Errors reject with an `Error` whose message reads like the rest of the web app.
- The frame grows with the page. The page has no scroll bar of its own.
- Tiffin's classes work as in the web app: `btn` (`primary`, `brand`, `danger`, `sm`, `lg`, `icon`),
  `card`, `group` with `row`s (`row-ico`, `row-text`, `sub`, `row-end`), `group-title`, `badge`,
  `callout`, `field`, `seg`, `muted`, `faint`, `small`, and the colour variables (`--brand`,
  `--ok`, `--danger`, `--surface`, ...), light and dark.
- Use the page itself for dialogs (a panel that opens in place): a modal in a frame sized to its
  content has no room.
- `crypto.subtle` is there (P-256, Ed25519, SHA-2): Dice and Blackjack check the Dabao's
  signatures with it.

## What a page can't do

The frame is `sandbox="allow-scripts"` with an opaque origin and this policy:

```
default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:;
media-src data: blob:; font-src <the site>; form-action 'none'; base-uri 'none'
```

- No network: no `fetch`, no scripts, images or styles from elsewhere. Everything the page needs
  is in its one file (images as `data:` URLs).
- Nothing of the web app's: not its pages, storage, owner key, WebHID or other apps. The page has
  no storage of its own either; data belongs on the Dabao (`docs/app-data.md`).
- No popups, forms or top-level navigation. A page that navigates its own frame is no longer the
  signed page: the web app closes it.
- No install, remove, pairing or touch windows: those stay in Tiffin's own screens.

What the sandbox doesn't stop: a page sees what people type into it and what its app answers. The
content policy closes the usual ways out, but browsers have others (WebRTC, for one), so treat
"it can't send your data anywhere" as trust in the developer, as with the app itself. The page can
draw anything inside its frame; Tiffin's header above it always shows the app's name and icon,
and the touch prompt is Tiffin's.

## Not yet

- Network access for pages that need it (a price feed, a relay): sites declared in `host.json`,
  shown at install like permissions.
- Pages in the TUI: the TUI keeps using `screen` and commands.
- Several files (scripts, images) in a page: bundle them into one file for now.
