# Production

What a client of the production record needs. All of it is public. Set up
2026-12-20 on the hobby host, beside staging; the app at app.dulybound.org
does not use it until it is promoted.

| What | Where | App on the host |
|---|---|---|
| Record | https://record.dulybound.org | `dulybound-record` |
| Witness | not on the internet: only the log asks it | `dulybound-witness` |
| Gate | https://gate.dulybound.org | `dulybound-gate` |
| Relay | https://relay.dulybound.org | `dulybound-relay` |
| Index | https://index.dulybound.org | `dulybound-index` |
| Paymaster (test money) | https://paymaster.dulybound.org | `dulybound-paymaster` |
| Adjudicator | https://adjudicator.dulybound.org | `dulybound-adjudicator` |
| Broker | https://browserid.me | |
| App | https://app.dulybound.org | `dulybound-app` |
| MCP server | https://mcp.dulybound.org | `dulybound-mcp` |

The services' identities are `paymaster@dulybound.org`,
`adjudicator@dulybound.org` and `manager@dulybound.org`. `dulybound.org` is
hosted at browserid.me's provider (`DULYBOUND_PROVIDER=https://idp.browserid.me`);
each service is registered there by the key its log prints. People's handles
are `@users.dulybound.org`, issued by the app.

One witness, run by us on the same host as the log. The paymaster is on test
money until card payments exist.

Never regenerate: `log.key` (record), `gate.key` (gate), `witness.pem`
(witness), `service-keys.json` (paymaster, adjudicator), each in its app's
`/data`. The index's `/data` can be deleted; it reads the record again.

The witness signs any state that the log's key signed and that extends the
last. So that nobody who gets hold of that key can have it sign a state of
their own, only the log reaches it: over the host's private network
`dulybound-record`, at `http://dulybound-witness.web:5000`
(`RECORD_WITNESSES`). Its name and its key stay what they were.

The record and the gate run one process at a time: a second one waits for the
first to end, and gives up after 30 seconds. Their apps have
`dokku checks:disable`, so that a deploy stops the old one before it starts
the new one; without that a deploy fails, and the old one goes on.
Deploy the record before the gate.

nginx in front of the record and the relay allows large headers
(`nginx.conf.d/headers.conf`), as on staging.

The log's verifier key, for `DULYBOUND_LOG_KEY`:

```
record.dulybound.org/log+1bcd8191+BqNR9lXCwljOZZHVblh8pvyTKdgWjDy7lwcO7EM/fmKX9lwS6QxC6Mt1bsYJbAJOqMM337LUPN7Hp5rYFNyI2p4kyqOJYog8MJjL3XSdCSd8GovNHBDDhvbAxBo7uyMDkkEp+J5MTgqwI+gZ3QJ4aSBpNrURidRHKa4joWI96aH9S6PtP+xV0kkF5XGsg5L+faGetjdV0rl8HWn1ijh26zw8YGbmfWpq6bG3BjPf8zSXqBTeCq61ezMyrcXuZ/PLJRkV+jtVY5eVlpr1KvHXPNpHtckH41SKtbEyf+abWLfz9KYFigRoOIuD7pRoO6Ge/NUe35HZZmKz54/7eSM1OhpaxpADMMk3VxmRTSizrQTB1E+R8dUaQmIuA1dNHl3HjNX2cqM2bfS6+rcOAqoguxiMShldaM/3oq7B6XYHuhX9aRfWQedCWsB5HB+uqmZnn4IWkiDihdy1KeWPELZyL9QkdTo1D1k/1g6toXOai1zAGh51hb/4kRUw8VxCkAkpfLwEaUh0GecKabc6AkJC5kCFDB32naEy5bEV7hXuVHME90PopzRcEmC3nWd7lCDezrMhVfsxQ0cprVwheMAbW9VSl92iFN1qv8wQa3xKXtKGNlOPqHwN+Lef0inbksgfP7FY2mZl3Eih65ytWybZ8oM1zKe/GiQH1vpwA8/YIFzhtcjChuGsEIy6+eVJa/BYziFo0RJC9Zv0Uo0xlRskLh8scRBtFw33IXbaakjhHtgoL6gZazAjQhlWirM6KtPJT0G9hAGkJunkdwZD0Vsgvie8M4iRPO6hUgEn2ngLEqLDsTUoAJ5L+wfw+6LoSuQp8rwn80YBHZgmXXoTjFICjlM25S3A1uzN1wyXon9YSebGs/JBcVHSnvurN7ICwjhKW3zdbwfc4g8fke2sAvCUZzwZ445n+KSkk19h1koibF7HQ/2+3BKbIUYa2I1QAZtYkpjVAOHYgAjOEXKLzl93N7iI/LJ8qxlrHktyPwgTBKAnhrOLnDkGk7FJUfxVIuysSfA6SwN31j3JeDw6t5xWw/jwKOHM17usYWDyEZEgsi+SDUykuNbD90g8AdJb25GG1qbdaeL4JyMA9/sbESphgQ5jtoqHUpVBcAm2ArWspxNmHGFPleiJ6bxkHTf8k6ZPW1WH5He136ohNTV8XuLk1DHKvxqvOtC80MpgK4hyOyLoK8NSrigzvKNhwGjnOBI0suH7qDQe+WQnepveuk7C04UkrQ+rs/hHD0tRhUPhkOMXnxgZFfGcaU62OTnGW9dtw3urEeJSCmgy3+pu2dVSiI/xyEbuphP8/0rm9qBOC0vKn/RoJNFG3t2IBDwX3Q0rpP65rVK7x1mIGyp1gT1QCRUKdYNJT3XdKpm++W44BjvO+SJilrqDdRTsLazZ4v37Y7VJsuQsZwYKNwxfztfTd8t4920L+jilybw6FY9ERm0ENjvYYDkvG4/9cigcIYhVdyGfzssyLYorBb/AFL42voRl+Fkk9ftDzfnZjOqjXfct+/XFvgMvy+nd0Rbom2y0UILyDUqyStyD17ZCKhEb/ju8A16f4fRzhwk5rrCh+lxvV6YTeAnN8hu6zYa7jDSfVGU+KYaGnczY5HRrMPvDl3j3ngmrjG4fyZc924GQWSRLrOr75zsCvfP8dBkgubQcxlK9Jmv3n0HEOQxeR+MXVY8CBslTWOzE+cq6QLN2M3hJTe8VrQwtfAjxysP6bhZDIEvN1WDRiTc9pS3acm4Y+KQ=
```

The countersigners', for `DULYBOUND_COUNTERSIGNERS` (with a comma between):

```
gate.dulybound.org/g+669db27a+Bmq25S3VIOSgGcuz34R8C6gxS7YlHDkM7yTW8RVeLmVF3bZOnIm7jQImEKn8KQcwuNobkTALVUXK3vaTpEuoXT1jnMfksdq7HPNLxGWCKKdG5zqv1YDPou/ziL5bN6Fte/QqiCoWRKX8gAxZ3JySSgU4CfW075uDjrZd3oQCDFWJQOavY2axt+YpjIfYzykogIPrJtHXsmXJkyT9mDp/HPbWlJQBCA+VJgdC+V1mpCLXJ3KrwpoLKq8qP2NlJPhbjOvdn7pEtwJ3YroQnvCNLs8QQHHsKMTeTvny5+6npSUSNyimjlDesID13vFeqNluOkQx0LmQ9oVRxdznCGZ+Rc5uYssNzrlPDPDVsVOLoAcDPOekuxSbsVeiI8uK0HPHf/qYDrkcQW3/3tnfWx7Xt6lIdPZoTkqa8xG7Mrd3xWLgR+yNBBCAXAUhFG1PUs2eG2F28BV057uOOdElKcMzqVbZOfvTI30Ab2mtQO2iwfCGG67v40/dgu9Rlje9wJcvT38d4NfctZlD1tiEfV+q04qixjjy+CNJ4IoB/T3hVDME393+Qs+dYuoGzjz/BVtQvNQt+1d13WiB+CgL82akOu/ntU9XQqv+My7HcW1xcsLUOfMxd+GPthV5N/tG6ZzZ7r7//hDU1sIoU7vzAmxAZxalQYimi7Ch7sCMhjbI9+6XyZ6TIIWThxZkC98WHSYCJwUAKUqja0niqfHN7B2P9KVl8tJrI/iEJmvdFkqruqsQahjo5rTHFrXa5GBSVinuI4fomFa6fB/R1vnEX0qCwQgueODsh2TDXW0Ud69ZGviFcY+nl2DiYBCx1Zb15dpsRHI1pYQ/OF8lILHL2+es2wasqErPL8D0oZvGAB3sf4zbRHC6/OGwcIjfoCyhsFnG6JHGLSP7f9lfbQTjNM4Wtc3J81aP+bxHtD4ai0NlhEYQ3TOYZ4AE9kNF4/aA5o4Grr04NuS0AJUzlzEPlULZmEO9MZriQhLhTnBMCKdK240Sufs54z6bGF1cRtSblRWLhZM2fT/ynuoVO5apgOK01k2jFLkZR896haEQAtS/st5uZxMHkWQzXBdRqyQv7KKYkUOHlO20AhXhspk1/JRcOg/AZQQqvXYEwiHLWVsa4fvRbSWfk19SfHQonPVs91/406YUJyDJ+wnjtY7aEJL7kX7dHDVBDVyo2ZwfOIHnqrgXM90YiAwlZeXKn1YQel5hHVthrxS2goX9F21lZl6qQ23p0wdK7pmtDbJ87uaActZr6Ysgxge6RmOvDEViDoTj1IPZMyMxPMUabxXWgDjCOYhJyCeDLKwFMIx4X1eVO1eN7nZkgQtflNo9pqtzOX7+sVt38seSlfpHSHE8On8ub8WBP7qaEiZ1jSw9VIVdYZFs7ub47qiqjiJH/1RxnsW8uyskNLu/ePfvuj/FTwdJ/rXEz2JN33MkacSOw3jXHNk/04rMxdxN/wa4dNghv0EwBuVzbRP1SzAB3KT3IediDtfD2Zio7RfzTY8aUkwulmAeJqZejsfsO3g8f4/nMjBJV/q0aPQbwQCc8+p9K0MpT3VhJEMDmSl1N4HVOBR/n1e0VDTYYr0fjfMa0kLgwyjPBsgTROpFupdEUl2oJQC/tsVKucqEBC+wzq85qSRL1VyRWUOhreLdsoX2HGKlrzDyxcbKveVpowmT/+jHArrQHwGVvv4M+hnujssirIY/iBipsAnBIwvaI9WNOO4h6jrdCB7HqU1baIP228il+oTlGBU=
witness.dulybound.org/w+594bccd8+Bg5PL7QaWb7Qpj9XdCVTPJ9bEGTTPAyE7+X+Rtyz1K5AehnzWV56OILDVIS118NmX4wxN+fMMyHm1vnRGXiwSKchMcGGrmV2lM2uKoRvgVtl95XUpVvot35eTMa6EhsFmA9xvwrqxisdGsbPg4SPkFIC/GASHOlOzYr+QE/leQq/YXx8tcNGtEuxgZYFNXU4w7+Hlkwwl9Ai2VmNE71Ob1U27ohWHRWtRqLwSM2HlZOMVqNm/oQhmsuumt1+d+YlefcMZILfuPc2KruKGq3+FTobDd80SFFXbhkXgZ96GaW5sWqSdKqsQWxVL7k8dqyCJ3dIeeUgAKzvYW3+krYflEA4LvmuDA23vmgTCIWDhiAO+HEdojwgg3gW6s1NmFkqYSEapAuRwdFqpr3t0GDhvhkjgkgQ8z8PhYVTkNKMGo872/UdKDTljqItzZyTyOZgyx07R2C/roiIc7RioGYsSvDDqTyEMwJ5uGZmXLevEVKmVyxzbNgYi1TLCMU6cQnpCZ3L0eoNck2811ucyFrbInQTTTFXaRMpk9PLppbIFgTEGtW/V0jP92bpyVyZdTbzuxXL27fTfVzE7Edw8YOI9AIz08iEB7GpQmYimYzgcyDXoHxq38i95HhVmAa0qdxKAbgYRRjmsfroHnqZarUOhzWJ3seGa41WBsVTD80JdsGk4+JJKiI0ChLlHjnVVuf8oRhBQNjXFQKsooQEh3JznwXiQ5/zIsAr6UC6hiOUzTu0+rIxoYr9KNL7vFxWXWosSRzbvV2yEBc0PkF3MBn4Ue3OHtOF0fzZeYmk/a93oM/PKOBlZxpi8d5IAX7BPvEoH6GBetYpKGW+7Xy6wFGihlUsLVT/4a88pM/nYxbQ1E3irS7bXnFh/RqdKg8dRhtyix0tGUsw0ftweiB2/RcIqktsAYZWNNN9G0B2Fdji5kcx6/SbMbH3lNUgPpqfCGG2PLWQZRUD39pp1ZzNnhHju8XSkAN3c43eU1DJ+RvzFMWE7iHPSLU4NOAR3xx2qg5obarSN1qDMM5MXd+CKjdI45qxs3r+CAuxzgBdSpreHXLohSMBy/JRfaZWYSQ0sRwDQ17LIS6EAlFryG5VqLT4vnteZxtGgRH4Y5ikRxvBPRIQZicl++Z4qQjnysqJBVvFD9J+KbzaA9SA5kJN2il9oL5SpbW074LogNpG+7RhrI/g39uyB6OmqP9hWfVNpj4ofkjeg2+Cvp6zeHihXldw3qmfewCdQ7lWwOfbRRPFVv9FB9sl4Ayab80aXwbfmfGpDpRNFEJ610FlEBrWLM2JJi0txjvBCX0+fTLMNagv12Pi+4objl2vLmr8echUSz8eOOZVQ3tOGYSyzRn2ckJsmOqWRdwN6vrsJ9MkO1A5+GBDiGy18eTYdeHjWnBEbL/Al1ogMW4oSXWkoAjzAcJW7ITQKTve9ddNy6qu/hArtN27zmVmxnQUouvEvLF38JSnhdwV5MdV35O8V9LtHEJQk74W1KPs/J+RqizYomfhJkSom818TK++3/mZsLH3X4KSeZgfmvzWb1ADTJu4Mzh31t4ErSuFnF/m4VlVCZ2pRTyIfkNCj5QRrNroyerNWhuYh6YcdD0vJ2vAFqOyZVs1TF4HGKUBqBvI/PAOeVVD65mLknWJXLjdjxzqwHC76R2xz05GQjO/f6auKv95uD6o86/ENWRwlBHk+8kasss1vKHblbA8KrUbVXldbgGcqrus5pFehEW/qmrR6iT4z911Tuk=
```
