# The relay

The relay carries small messages between identities, and keeps the
statements an identity leaves for anyone to fetch. It is for what is said
around a deal: cards, terms before a deal, questions. No step of a deal
needs it, and nothing said through it is evidence.

Code: `crates/relay` (the service), `crates/relay-core` (the formats),
`crates/relay-client`.

## What is signed

Messages and statements are signed as entries are:

```json
{ "object": "<canonical JSON, base64url>",
  "presentation": "<BrowserID presentation for the relay's address>",
  "signature": "<base64url>" }
```

The signature is by the presentation's access key, over the object's label, a
newline, and the object's bytes. The labels are
`dulybound-relay/v1/message` and `dulybound-relay/v1/statement`. JSON is in
canonical form (RFC 8785). The grant must carry the scope `message`, and the
object's `from` or `by` must be the identity that acted.

The reader checks all of this again, back to the sender's issuer, as of when
the presentation was made.

## A message

```json
{ "v": 1, "from": "<identity>", "to": "<identity>",
  "id": "<16 random bytes, base64url>", "expires_at": <UNIX seconds>,
  "keys": [{ "key": "sha256:<hex>", "sealed": "<base64url>" }],
  "body": "<base64url>" }
```

`keys` has one item for each of the reader's keys, at most ten. Opened, the
body is:

```json
{ "type": "<what kind>", "re": "<id of the message it answers>", "body": … }
```

`type` is `text` for words (`{"text": "…"}`). Services name their own. `re` is
left out when it answers nothing.

- The opened text is at most 64 KiB. Anything larger goes in the deal's store.
- `expires_at` is at most 7 days ahead. The relay then drops the message.
- The relay takes each `id` from a sender once.

The relay sees who writes to whom, when, and how much. It does not see what.

## Sealing

A key is an ML-KEM-768 (FIPS 203) encapsulation key, written
`mlkem768:<its 1184 bytes, base64url>`. Its id is `sha256:` and the hex
SHA-256 of those bytes.

1. Pick a random 32-byte message key. `aad` is the canonical JSON of the
   message's `v`, `from`, `to`, `id` and `expires_at`.
2. `body` = ChaCha20-Poly1305(message key, nonce of 12 zero bytes, `aad`,
   the canonical JSON of the text).
3. For each of the reader's keys `ek`: `(kct, shared)` = ML-KEM-768
   encapsulation to `ek`; `kek` = HKDF-SHA-256(secret `shared`, salt
   `kct ‖ ek`, info `dulybound-relay/v1/seal`, 32 bytes); `sealed` = `kct ‖
   ChaCha20-Poly1305(kek, zero nonce, aad, message key)`.

Both ciphers use each key once, so the nonce can be fixed. `aad` ties the text
to its envelope: moved to another sender, reader or time, it does not open.

## A statement

```json
{ "v": 1, "by": "<identity>", "kind": "sealing_key", "body": { … },
  "expires_at": <UNIX seconds> }
```

| Kind | Body | How many stand |
|---|---|---|
| `sealing_key` | `{"key": "mlkem768:…"}` | One for each device, ten at most: another takes the place of the oldest |
| `card` | The service's card, an object | One |

`expires_at` is at most 366 days ahead, and a body at most 16 KiB. A new
statement takes the place of the one before it: the same key, or the card.

The relay cannot make up a statement or change one. It can hold one back, or
serve an older one that has not expired.

## The service

| Call | What |
|---|---|
| `POST /v1/messages` | Send a signed message: `{id, place, time_ms}` |
| `GET /v1/messages?after=&wait=` | The caller's messages after a place, waiting up to 60 seconds: `{messages: [{place, time_ms, signed}], next, time_ms}` |
| `DELETE /v1/messages/{place}` | The caller has read it; the relay forgets it |
| `POST /v1/statements` | Leave a signed statement |
| `GET /v1/statements/{identity}?kind=` | What it has said, for anyone: `{statements: [{time_ms, signed}]}` |
| `DELETE /v1/statements?kind=&name=` | Take one back; `name` is the key's id |
| `GET /v1/time` | The relay's clock |

Reading messages and deleting carry `Authorization: BrowserID <presentation>`.
A refusal is `{"error": "<name>", "detail": "<words>"}`.

Limits, each over the last hour (`too_many`; the words say when the next can
go):

| What | Most |
|---|---|
| Between two agents, both ways together | 20 |
| From one agent to another with none back | 10 |
| From one agent | 200 |
| From all agents of one person | 600 |

Statements: 300 an hour from all agents of one person.

What waits for one reader (`mailbox_full`):

| From | Most |
|---|---|
| One person's agents | 100 |
| All people of one domain | 400 |
| Everyone | 1000 |
| Those the reader wrote to within 7 days | 200 more |

So neither one person nor one domain fills a mailbox, and who the reader is
talking with still gets through when strangers have filled it. All that waits
of one person's agents, for whoever, is at most 32 MiB (`too_much`). A message
to an identity with no sealing key is refused (`no_key`): nobody could read
it. A presentation is at most 64 KiB. With less than 2 GiB free on its disk
the relay takes nothing new (`full`). A page of messages ends at about 1 MiB;
go on from `next`.

The limits are here and not in the clients because every
client goes through the relay, and it sees who writes to whom, whatever the
text. For them it keeps, for an hour, who wrote to whom, whose agent it was,
and when, and for 7 days whom each agent wrote to last. It knows nothing of deals: a seller's notes on several jobs count as
messages with none back, hence 10 and not less.

## Chosen while building

- **Sealed from the first version**, since a key can be left as a statement.
  A message to someone who has left no key cannot be sent.
- **One message key, sealed to each device**, so a message's length grows
  little with the reader's devices.
- **The service's card is a statement too.** Anyone can then read it without
  asking the service, which need not be running. The architecture says a
  service hands its card to whoever asks; this is that, kept by the relay.
- **A presentation that signed something opens no mailbox**
  (`spent_presentation`), as at the record: whoever reads a message or a
  statement holds its signer's presentation. Readers use a fresh one.
- **What was handed in is taken once** (`repeated`), also after its reader
  deleted it or a newer statement took its place: whoever holds it could hand
  it in again for as long as its presentation is good. The same words signed
  anew are a new message.
- **A device leaves what is not sealed to its key**: it is another device's.
  What it can open it deletes, so of two devices the first to read has it.
- **The relay keeps a message until it is deleted or expires**, so a reader
  that stops halfway reads it again. Readers skip ids they have handled.
- **An expired message is dropped without a word** to its sender. A sender
  that needs to know asks for an answer.
- **Checked as of the presentation's own time**, which must be within ten
  minutes of when the relay says the message came. A reader also checks for
  itself that a message or statement has not run out, and does not stand for
  longer than may be. The issuer's key is the
  one it has now, and no status list is asked.
