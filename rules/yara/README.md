# YARA rules (not evaluated yet)

The `.yar` files in `windows/`, `linux/` and `yara/` are file-content rules:
their conditions inspect bytes of a file (`int16(uint32(0x3C) + 0x5c)`, string
offsets, `all of them`, ...).

The agent does not collect file contents, and the server has no YARA scanner,
so these rules are **not evaluated**. An earlier version of the server matched
the literal strings of these files against process command lines and called
the result "YARA"; that is not what these rules mean and it produced both
false positives and false negatives. That engine was removed.

To use this corpus, the next step is to add a real scanner (for example
`github.com/VirusTotal/yara-x/go`, which is CGO-free) plus file collection in
the agent. Until then, the detection surface is the Sigma corpus in
`../sigma`, which is evaluated on process and network events.
