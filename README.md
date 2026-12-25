# Ridgeline Garmin relay

A small private go-between for one person. Garmin's personal API cannot be called from a web page, and a key in a web page would not be safe anyway. This Cloudflare Worker holds the key; Ridgeline signs in to it with a passkey (Face ID).

**It can read:** your list of rides and snow days, and the file of one activity.
**It has no route for:** sleep, weight, food, heart-rate history or anything else the key could open. It cannot change anything on Garmin.

## Set up

1. Garmin Connect on the web: Settings, Personal API Key, Create Key. It is shown once. Never put it in this repository, in a chat, or in Ridgeline.
2. Deploy this folder to your own Cloudflare account and enter `GARMIN_API_KEY` and a random `SETUP_CODE` (20 characters or more) as **secrets**.
3. In Ridgeline: Your rides, Connect Garmin. Enter the relay address and the setup code, then confirm with Face ID.
4. Delete `SETUP_CODE` in Cloudflare. No further devices can be added until you set a new one.

## If something goes wrong

- Lost device: delete its `passkey:` entry in the `STORE` namespace.
- Any doubt about the key: delete it in Garmin Connect. Changing the key on the relay also ends every open session.

## Known limits

- Sessions last 20 minutes and are kept in the page's memory only.
- Every project on `tothur.github.io` counts as the same site to the browser. A passkey still needs your face or passcode each time, but a custom domain would separate them fully.
- Used sign-in requests are remembered in Workers KV, which can take up to a minute to agree everywhere.
