# GP specification comparison scripts

Used for docs/gp-1.4-delta.md (sections 4 and 6). They read the
GlobalPlatform TEE Internal Core API specifications converted with
`pdftotext -layout` (the PDFs and texts are not in this repository; GlobalPlatform
publishes them under its own licence).

- `gpconst.py`: every `TEE_* 0x........` pair per version against the
  values in OP-TEE's libutee headers.
- `gpproto.py`: `TEE_*` function prototypes of two texts or headers,
  annotations and parameter names dropped, types compared.
- `gpstructs.py`: `typedef struct/union/enum` definitions of two texts.

The parsing is heuristic: page breaks inside a prototype and unusual
layouts give false "new" / "gone" entries, so every reported difference
was checked against the text before use.
