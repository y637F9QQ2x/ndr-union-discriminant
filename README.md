# NDR Union Discriminant Auditor

Finds every NDR (MIDL) union in a Windows PE's type format strings and reports a
union arm and discriminant integrity verdict: a static precondition detector for
the RPC and COM union type-confusion bug class. For each
`FC_ENCAPSULATED_UNION` and `FC_NON_ENCAPSULATED_UNION` it decodes the switch
type, every arm (case value and arm type) and the trailing default arm, then
flags the conditions that let a client pick an arm whose type does not match the
memory it is applied to.

All commands are in the `Plugins > NDR Union Discriminant Auditor` menu; the
settings are under `Settings > NDR Union Discriminant Auditor` (keys
`ndr_union_discriminant.*`); log messages come from the
`NDR Union Discriminant Auditor` logger.

## Features

- **Decodes union bodies, not just their presence.** For each union opcode in a
  type format string the auditor reads the `union_arm_selector`: the memory
  size, the arm count, each `(case value, arm type)` pair and the trailing
  default arm. Arm types are resolved to a scalar base type, a pointer, an
  aggregate (struct, array, string or nested union) or an empty arm, following
  the one signed offset an arm may carry to the opcode of its target descriptor.
- **Flags the type-confusion preconditions.** Each finding carries a verdict and
  a set of flags:
  - `mixed-pointer-scalar`: the union has both a pointer arm and a scalar arm,
    so one discriminant reads the same bytes as a pointer and another reads them
    as an integer.
  - `no-default-arm` / `empty-default-arm`: a mismatched discriminant raises an
    exception (an availability signal) or is silently dropped.
  - `client-settable-switch`: for a non-encapsulated union, the `switch_is`
    correlation descriptor is not a constant, so the discriminant is derived
    from client-supplied data; an encapsulated union carries its discriminant
    inline on the wire (`inline-discriminant`).
  - `multiple-pointer-arms`, `pointer-and-aggregate-arms`, `callback-switch`.
- **Ranks findings by a verdict** from `type-confusion-precondition` (mixed
  arms with a client-settable switch) down to `scalar-union`, and reports them
  as a Markdown table, as comments in the view, or as JSON.
- **Offline and self-contained.** The core parses the PE's bytes and reads the
  format strings itself; it needs no Binary Ninja analysis, so the same analysis
  runs over a file without the product.
- **Bounded and honest.** Every read is bounds-checked against its section, the
  arm count and the candidates examined are capped, and when a cap is reached
  the report says "at least N" rather than silently dropping findings.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`) once it is
listed there, or copy (or clone) this repository into the Binary Ninja user
plugin directory (`Plugins > Open Plugin Folder...`) and restart Binary Ninja.
It needs Binary Ninja build 10601 or later with Python 3 and no other packages.

## Usage

| Command | What it does |
|---|---|
| Plugins > NDR Union Discriminant Auditor > Audit NDR Unions | Scans the view for NDR unions and shows a report, without changing the view. |
| Plugins > NDR Union Discriminant Auditor > Comment Flagged Unions | Places a `[ndr-union-discriminant]` comment on each flagged union (one undo step). |
| Plugins > NDR Union Discriminant Auditor > Export Findings... | Writes the findings as JSON. |
| Plugins > NDR Union Discriminant Auditor > Remove [ndr-union-discriminant] Comments | Removes every `[ndr-union-discriminant]` comment line (asks first; other comment text stays). |

Notes:

- Commands that scan the view run as a background task with Cancel; the changes
  of one command are a single undo step. The audit is kept for the session, so a
  second command does not scan again; changing the segments or a scan setting,
  or writing, inserting or removing bytes in the view (for example a patch),
  starts a new scan.
- The auditor scans a PE's data sections by default. It is a static precondition
  detector: a flagged union is a place to look, not a confirmed vulnerability.
  Confirming one needs the server's access checks and the surrounding
  marshalling, which this plugin does not model.
- The scan is heuristic over a section's bytes: a union is reported only when it
  decodes cleanly (a valid switch type, a well-formed correlation descriptor and
  arms that each resolve to a known descriptor opcode), which rejects almost all
  unrelated bytes, but a hand-crafted byte run could still imitate one.
- The report lists, for each finding, where the discriminant comes from (a
  top-level parameter at a stack offset, a structure field, a constant, an
  expression callback, or the inline discriminant of an encapsulated union) and
  the union's memory size; the JSON export carries the same text as
  `switch_source`.

Settings:

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `ndr_union_discriminant.scanAllSections` | Scan executable sections too | false | Also scan executable sections (format strings normally live in data). |
| `ndr_union_discriminant.reportScalarUnions` | Report scalar-only unions | false | Also report unions whose arms are all scalars and carry no other signal. |
| `ndr_union_discriminant.showReport` | Show report | true | Show a Markdown report after a command. |

### Scripting

Auditing stores a summary in the view metadata under
`ndr_union_discriminant.state` (`format` is `ndr-union-discriminant-state` and
`version` is `1`; treat anything else as absent):

```python
info = bv.query_metadata("ndr_union_discriminant.state")
info["findings"], info["entries"][0]["address"], info["entries"][0]["verdict"]
```

The analysis in `ndr_union_discriminant.core` works without Binary Ninja, for
example on a file:

```python
import json

from ndr_union_discriminant.core.unions import audit_pe, AuditOptions
from ndr_union_discriminant.core.report import export_json

audit = audit_pe(open("rpcss.dll", "rb").read(), AuditOptions())
print(json.dumps(export_json(audit, "rpcss.dll"), indent=2))
```

## Limitations

- The auditor reads NDR20 (`-Oicf`) format strings, the common MIDL output. It
  reads the 4-byte correlation form, the robust 6-byte form and the 16-byte
  range-on-conformance form, but it does not decode NDR64 union tables, which
  Microsoft does not document as format-string tables.
- One image uses one correlation form. Because the stub descriptor is not read
  (see below), the form is chosen per image as the one most union candidates
  decode with; a union that decodes only with another form is still reported,
  with `medium` confidence, and the report's Scan section counts such unions.
  When forms tie, only a union that decodes with none of the tied forms is
  marked off-form, and the Scan section says the vote was tied.
- An encapsulated union is reported only when its memory increment (the arm
  offset after the discriminant) is 1, 2, 4 or 8 and at least the discriminant
  size, the values MIDL emits; other byte runs that start with the opcode are
  not unions.
- It reports a precondition, not a confirmed bug: whether a flagged union is
  actually reachable with an attacker-chosen discriminant depends on the
  server's registration, security callback and access checks, which are outside
  a byte-level format-string scan.
- The scan locates unions by their opcode in the data sections and validates
  each candidate structurally; it does not follow the
  `RPC_SERVER_INTERFACE` to `MIDL_STUB_DESC` chain, so it does not attribute a
  union to a specific interface or procedure. It reports the section and address
  instead.
- An arm's type is classified by the opcode its offset points at, not by a full
  decode of that type, so "aggregate" covers structs, arrays, strings and nested
  unions without distinguishing them.
- A union that declares more than 512 arms (the format allows up to 4095) is not
  decoded. The report and the JSON export carry a warning that counts such
  candidates (those whose arm block is mapped and starts with valid arms), and
  the union count is then a lower bound.

## Prior art

Reasoning about an NDR union as a type-confusion signal, and decoding NDR format
strings at all, is work that others did and shared first, and they deserve the
credit. This plugin adds one focused layer - a per-union arm and discriminant
integrity verdict from the format-string bytes - on top of their decoding work.
Many thanks to their authors:

- [RPC-Triage](https://github.com/talha-nazeef-ahmed/RPC-Triage) by
  talha-nazeef-ahmed (MIT license) is the closest prior art for the core idea: a
  Ghidra script that already treats a non-encapsulated union as a type-confusion
  attack-surface signal and weights the presence of `FC_NON_ENCAPSULATED_UNION`
  when ranking RPC interfaces. This plugin adds a decode of each union body (arms,
  case values, the default arm, pointer and scalar classification and the origin
  of the `switch_is` discriminant) and a per-union verdict.
- COMFUSION (Yuxing Zhang, Jiahao Cao and others, USENIX Security 2023,
  "Detecting Union Type Confusion in Component Object Model") detects union type
  confusion in compiled Windows COM binaries with MIDL-guided taint and symbolic
  execution. It targets the COM runtime dynamically and finds actual confusions;
  this plugin emits a static byte-level precondition verdict over the RPC NDR
  type format string.
- [NtObjectManager / NtCoreLib](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  by James Forshaw (Google Project Zero, Apache-2.0 license),
  [RpcView](https://github.com/silverf0x/RpcView) (GPL-3.0 license) and
  [NDRaider](https://github.com/zeroscience/NDRaider) by Zero Science Lab
  (MIT OR Apache-2.0 license) all decode the union opcodes as part of
  reconstructing IDL, a type, or a fuzzing grammar; this plugin adds a per-union
  arm and discriminant verdict.

No code from these projects is used; this implementation follows the public
Microsoft "RPC NDR Format Strings" documentation and [MS-RPCE] for the
`FC_ENCAPSULATED_UNION` and `FC_NON_ENCAPSULATED_UNION` layout, the shared union
arm selector, the correlation descriptor and the simple-arm marker. This plugin
is not affiliated with or endorsed by any of these projects, their authors,
Google or Vector 35.

## Development

The core in `ndr_union_discriminant/core/` uses only the Python standard
library. The tests replace Binary Ninja with a stub of its Python API
(`tests/fake_binaryninja`), so no Binary Ninja installation is needed:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/
python -m coverage report
```

The PE images the tests analyze are synthetic: `tests/pefixtures.py` builds them
in memory around NDR union format strings it lays out exactly as the MIDL ABI
describes, so no compiler, linker or Windows DLL contributes a byte. Tests that
need something outside the repository are skipped unless an environment variable
turns them on:

| Variable | Effect |
|---|---|
| `NDR_UNION_DISCRIMINANT_SAMPLES` | A directory: audits every PE below it (for example a copy of `system32`). |
| `NDR_UNION_DISCRIMINANT_PERF` | `1`: also checks the time bounds of the fuzz test (off by default because shared CI runners are slow; the work caps are checked by counts either way). |
| `BN_PYTHON_API` | Binary Ninja's `python` directory: the API conformance test compares the stub with its sources (the usual install locations are tried without it). |

## License

Third-party material and credits, with thanks:

- `.github/workflows/release.yml` is the release workflow of
  [Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT license), copied
  unmodified as its header invites; its notice is in `.github/PROVENANCE.md`.
- The stand-in in `tests/fake_binaryninja/` was written for these tests and contains no code
  of Binary Ninja, but it repeats names, signatures and enumeration values of the Binary
  Ninja Python API ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api),
  MIT license, Copyright (c) 2015-2026 Vector 35 Inc); its notice is in
  `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
