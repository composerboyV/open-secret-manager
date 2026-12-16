# Browser extension

The extension puts a login you choose in the Open Secret Manager app into
the page you are on. It does one thing, and only when you press its toolbar
button:

1. It takes the tab's address from the browser. A page that was not opened
   over https is refused there and then.
2. It puts a small script into the page's own document, never into a frame
   inside the page, to find the login form. If there is none, it stops.
3. It asks the app, through the native messaging host, for a login for the
   page's origin. The request names the tab, the document, and the origin,
   and nothing else.
4. The app's window comes forward. You choose the login there, or deny.
5. When the answer comes back, the extension checks that it is for exactly
   that request, tab, document, and origin, asks the browser once more what
   the tab shows, and puts the user name and password into the form. It
   does not submit the form.

A card goes the same way into a checkout form, the card's fields into the
page and into its frames of the same site; the app shows which field goes
where.

If the page goes away while the request waits (a navigation, a reload, the
tab closing), the request is withdrawn and a late answer is dropped.

The button shows how the request stands: `…` while the app waits for you,
`✓` after a fill, `!` with an explanation in its tooltip when nothing was
filled.

## What it can and cannot do

In its recommended default **Desktop mode**, its permissions are `activeTab`,
`scripting`, `nativeMessaging`, and `storage`, and access to all sites only
if you turn it on (below). Without that, it has no access to a page until
you press the button on that page, and then only to that tab. It runs
nothing in pages otherwise, keeps only when it last paused a site's passkey
requests for the browser session, and shows nothing inside a page. It never
receives a list of what your vault holds: the app shows the choices, and
sends back only the one login you picked.

The extension also supports two opt-in desktop-free modes over an owner-run
`osm-relay` WebSocket endpoint (Track 1 phone-backed remote fill, and
Track 2 opt-in standalone WASM vault); see
[ADR 0002](../../docs/adr/0002-browser-extension-without-desktop.md) and
[PRIVACY.md](../../PRIVACY.md) for their exact storage and security
boundaries.

## Passkeys, and a payment provider's frames

On its options page (in the browser's list of extensions, Options) one
switch gives it access to all sites, which the browser asks you about.
With it on, it puts a small script into every https page, and a page's
request for a passkey goes to the app, which asks you what to do: save a
new passkey there, sign in with one, or leave the request to the
browser's own passkeys. A request the app does not answer, such as one
for a site whose passkeys your vault does not hold, or one made while the
app is not running, goes to the browser's own as if the extension were
not there. The access also lets a press fill a card's number into a
payment provider's frame, which is another site. With the switch off,
nothing of the extension runs in pages. Firefox 128 or later is needed.

It never fills silently on its own, and it fills a login only into the page
itself, never into a frame. Login fill, sign-up/change-password generation,
explicit save-login capture, card/identity fill, and optional TOTP copying
all wait for your confirmation in the vault host. A login is offered only
for the exact origin of its stored address; see [the format contract](../../docs/formats.md#implemented-fill-protocol-phase-5-stop-1).

## Installing

For Chromium-based browsers, from the
[Chrome Web Store](https://chromewebstore.google.com/detail/pnjdoenkfffomcidikbkcegcpgipdjog);
for Firefox, from its page on Firefox's add-ons site
([`addons.mozilla.org`](https://addons.mozilla.org/addon/open-secret-manager/)),
or build and load it as a temporary add-on as below. Then, in the desktop app,
open Browser and connect that browser, so that it knows where the native
messaging host is. The copy from the Chrome Web Store has an ID of its own,
which the desktop app accepts from version 0.1.1 on; a Chromium browser
connected with an earlier version is shown as connected to something else
until it is connected again.

On Windows the desktop app tells Chrome, Edge, Brave, Chromium and Firefox
where the host is through a value under the current user's registry key
rather than a file in a folder. Windows desktop installers are published in
GitHub Releases (see the root [README](../../README.md#getting-it)), though
the native-messaging bridge has so far been exercised mainly on GitHub's
Windows CI runners with a stand-in browser rather than broad physical
Windows browser testing.

## Building and loading

With Rust (`wasm32-unknown-unknown` target), `wasm-bindgen-cli 0.2.128`,
Node 24, and npm:

```text
# From the repository root (or unpacked AMO source archive root):
sh scripts/build-extension-wasm.sh

cd apps/browser-extension
npm ci
OSM_REQUIRE_WASM=1 OSM_REQUIRE_WASM_VAULT=1 npm run build   # dist/chromium and dist/firefox
```

Without building the two WebAssembly modules first, `npm run build` still
produces a thin desktop-only bundle (with Track 1 remote mode and Track 2
standalone mode stubbed out).

`scripts/package-extension.sh` builds both WebAssembly modules and the
extension from a clean commit into `dist/extension/<commit>/`: the Firefox
add-on, the Chromium extension without the `key` (the Chrome Web Store sets
the ID), and the self-contained source archive (Rust workspace +
`apps/browser-extension` + `scripts/build-extension-wasm.sh`) from which
running the commands above reproduces `dist/firefox`.

In a Chromium browser, open `chrome://extensions`, turn on Developer mode,
choose Load unpacked, and pick `dist/chromium`. The `key` in the Chromium
manifest fixes the extension's ID, which the native messaging host of a
debug build allows; a release build allows only the Chrome Web Store's. Then, in the desktop app, open Browser and connect that
browser, so that it knows where the host is.

In Firefox, open `about:debugging`, choose This Firefox, then Load
Temporary Add-on, and pick `dist/firefox/manifest.json`. A temporary add-on
is gone when Firefox quits; the copy on Firefox's add-ons site, signed by
Mozilla, stays. Then connect Firefox in the app's Browser panel.

## Publishing a new version

`scripts/publish-extension.mjs` uploads what `scripts/package-extension.sh`
made to Firefox's add-ons site and the Chrome Web Store. Both stores review
the version before it is public.

1. Raise `version` in both manifests (`manifest.firefox.json` and
   `manifest.chromium.json`), commit, and package that commit:
   `scripts/package-extension.sh`.
2. Check the package and the credentials, with nothing uploaded:
   `scripts/publish-extension.mjs publish --dry-run`.
3. Upload: `scripts/publish-extension.mjs publish`. It shows the version, the
   files and their hashes and asks for a `yes`; `--yes` skips the question
   (a terminal is needed otherwise, so not from Claude Code's `!`). If the
   first store is sent and the second fails, the message says which is in
   review: send only the other one again. A run that sent a version but could
   not save a detail (Firefox's notes for the reviewers) ends with exit
   status 2 and says what to add by hand.
   `publish firefox` or `publish chromium` does one store. `--staged` has the
   Chrome Web Store hold the approved version, for the owner to publish.
4. `scripts/publish-extension.mjs status` says what each store holds.

Firefox's copy is sent as a listed version with the source archive and the
notes for the reviewers (how to build it). The script refuses a Firefox
version that is not newer than the one approved there (the Chrome Web Store
refuses one whose version was not raised, by itself), and a package whose
manifest has another version than its name. Even `--dry-run` asks Google for
an access token (a POST to its token endpoint); nothing is uploaded.
Descriptions, screenshots and the Chrome Web Store's privacy answers are not
sent: they are changed in the stores' dashboards.

### The keys, made once

The script takes them from the environment, else from the macOS keychain
(service `osm-extension-publish`, the variable's name as the account); they
are not read from the command line, and are never printed. Anyone who has
them can put a version in the stores, so they are not kept in the
repository. In a Terminal, for each name below:

```text
security add-generic-password -U -s osm-extension-publish -a OSM_AMO_JWT_ISSUER -w
```

(it asks for the value; it is not typed on the command line; `-U` replaces a
key that is there already).

- **Firefox:** `OSM_AMO_JWT_ISSUER` and `OSM_AMO_JWT_SECRET`, from the
  add-on developer hub's "Manage API Keys" page on addons.mozilla.org.
- **Chrome Web Store:** the API (version 2) needs a Google Cloud project
  with the Chrome Web Store API turned on, an OAuth client of the type
  "Desktop app" (`OSM_CWS_CLIENT_ID`, `OSM_CWS_CLIENT_SECRET`), and the
  publisher ID shown on the developer dashboard's account page
  (`OSM_CWS_PUBLISHER_ID`). The account that owns the extension has to be
  among the test users of the project's OAuth consent screen (Audience).
  The fourth, `OSM_CWS_REFRESH_TOKEN`, is made by the script, once, with the
  client's ID and secret already in the keychain:

  ```text
  scripts/publish-extension.mjs login
  ```

  The browser opens; sign in as that account and allow it. The answer comes
  back to a port on this machine, and the token goes into the keychain
  without being printed (`--print` shows it instead, where there is no
  keychain). While the consent screen is in "Testing", Google lets a refresh
  token expire after seven days: publish the app (to "In production"; it
  stays the owner's own) or run `login` again when `check` says
  `invalid_grant`.

`scripts/publish-extension.mjs check` says whether they work. The script's
own test, which runs it against stand-ins of the two stores, is
`node --test scripts/publish-extension.test.mjs`; with `OSM_TEST_KEYCHAIN=1`
it also saves a token into a keychain file of its own (and deletes it).

## Checks

```text
npm run typecheck
npm test             # the extension's own checks on addresses and answers
npm run test:e2e           # in headless Chromium, see below
npm run test:e2e:firefox   # the same tests in headless Firefox
```

`npm run test:e2e` needs the host and the stand-in for the app built first
(`cargo build -p osm-native-host -p osm-vault-browser` in the repository
root) and Playwright's Chromium (`npx playwright install chromium`). It
runs the built extension in headless Chromium against test pages served
over https under made-up `.test` names. The native messaging host is the
real binary, started by the browser; the app is played by `osm-fill`, which
runs the app's own session code on a real vault. A second set of tests puts
a host that answers wrongly on purpose in the real one's place.

In Chromium the toolbar button is pressed through the browser's debugging
interface, which grants the tab what a real press grants; nothing there
clicks a real toolbar.

`npm run test:e2e:firefox` runs the same tests in the Firefox installed on
this machine (`/Applications/Firefox.app`, or the program `OSM_FIREFOX`
names), headless, with a scratch home folder and profile, so that your own
Firefox and its settings are not touched. The extension is installed as a
temporary add-on and its toolbar button is clicked in Firefox's own
interface. The driver for Firefox is fetched on first use.

On macOS the browser starts the host, and the fake host, from a copy in
`~/Library/Caches/OpenSecretManager-tests`, one per build, because a
browser there does not start a program kept on an external disk: the host
is left hanging before it runs, and every test waits at "Asking Open Secret
Manager…" until it fails after 90 seconds. A copy is made the first time a
build is tested and kept, so that macOS checks each build only once; the
copies of older builds are removed. `with-app.mjs`'s `OSM_HOST` is started
where it is.

`node e2e/with-app.mjs` does the same against the desktop app itself, for a
check by hand: it presses the button on a test page and prints what the
button says and what ended up in the page, while you decide in the app.
With `OSM_BROWSER=firefox` it uses Firefox, which has to be connected in
the app's Browser panel first.
With `OSM_HOST` naming the host inside a packaged app, the Chromium check
registers that host, which checks the package as a whole.

The icons in `icons/` are the project's icon at the sizes browsers ask for
(at 16 px, the shield and its keyhole alone), and `store/` holds the Chrome
Web Store's icon, tile, and screenshots. `node scripts/icons.mjs`, at the
repository's root, draws them again with every other size of the icon.
