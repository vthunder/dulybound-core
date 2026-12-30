# Putting the record back from a backup

Each app's data is copied every night. This says what to do when one of them
must be put back, and what is lost.

## What the log does by itself

After a start the log gives no line a place until every countersigner (the
gate and the witness) has said how far it signed. If one signed more lines
than the log has, the log was put back from a backup. The places it would
give out are taken, and somebody may hold a receipt for them. Then

- it takes no line and signs nothing: `POST` answers 503;
- `/healthz` answers 503 with `lines_missing`, and says who signed how many;
- it can still be read.

While a countersigner does not answer after a start, lines wait up to 15
seconds and are then told to come again. That needs no repair: it ends when
the countersigner answers.

## Which case it is

**Only the record's data was lost.** The gate's copy has every line.

1. Stop the record, and put its data back from the newest backup.
2. Copy the gate's `copy.sqlite` with SQLite's own `.backup` to where the
   record can read it, such as its `/data`.
3. With the record's settings and data, and the record still stopped:
   `record-log take-back /data/copy.sqlite`. It takes the lines the log lacks,
   and nothing at all if the copy is of another log or lacks one of its lines.
4. Start the record. It is whole when `/healthz` answers 200.
5. Delete the copy.

The lines are back, and every receipt stays good. What is **not** back is the
content of the entries since the backup: a line holds only a hash. A deal that
moved in that time shows its state from before. The parties' own agents may
hold the entries. Look at every deal with a line at or after the size the
command printed first.

**Only the gate's data was lost.** Put it back from the newest backup. It
takes the lines it lacks from the log. If it stamped lines since then, it does
not know them and refuses to sign: set `GATE_LOST_STAMPS_BELOW` to the log's
size, look at those lines, and take the setting away.

**Only the witness's data was lost.** Put it back. It signs the next state
that extends the last one it remembers.

**All three were lost.** Put all three back from the *same* backup. Then
nobody here remembers the lines since, and the log gives their places out
again. A receipt from that time and a new one can then both be good for one
place. Before starting, compare with the last published state anyone kept
(`/checkpoint`, or a receipt): if its size is larger than the log's, lines
were lost, and people must be told from which time on.

Never make new keys for any of them: put `log.key`, `gate.key` and
`witness.pem` back with the data.
