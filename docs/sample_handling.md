# How MARS handles samples

MARS reads sandbox **reports**. It does not run programs. This page states what happens to a file that a user uploads, and what the project folder may contain.

## An uploaded file

1. **It stays in memory.** The web framework normally moves an upload larger than 1 MB into a temporary file. MARS raises that threshold to the upload limit (`app/server.py`, `MultiPartParser.spool_max_size`), so the upload is never written to disk by MARS. The test `test_an_upload_is_never_written_to_disk` fails if this changes.
2. **Its size is checked twice.** A request whose `Content-Length` is over the limit is refused before its body is read. The bytes that are read are counted again (limit `MAX_UPLOAD_MB`, default 100 MB). Both answer `413`.
3. **It is never executed, opened or unpacked.** The only operations on the bytes are: computing the SHA-256, and, for a file whose name ends in `.json`, parsing it as JSON.
4. **Its name is not trusted.** Folder parts are removed and every character outside letters, digits, space, dot, brackets and hyphen is replaced (`agent_one/intake.py`, `clean_name`).
5. **A JSON report** is checked for the structure of a CAPE report (a `behavior` object with valid process and summary fields) before anything else is done. A report that names a different sample hash than the upload is refused.
6. **A sample (any other file)** is used in one of two ways:
   - No CAPE server is configured (`CAPE_URL` is empty): only the hash is used, to look up a stored report. The bytes are dropped when the request ends. If no report exists the answer is `404`.
   - A CAPE server is configured: if no finished report exists for the hash, the bytes are sent to that server over its REST API, and MARS waits for the report. The file then exists on the sandbox, not on the MARS host.
7. **What is stored** in the database is the analysis result: the summary, the report and the measurements. The uploaded bytes and the raw CAPE report are not stored.

When MARS runs behind the web container of `compose.yaml`, that container passes the upload straight through (`proxy_request_buffering off`), so it does not write a temporary file either.

## Text from the sample

File names, command lines, registry values and strings in a report were produced by the sample and may be written to mislead a reader or a language model. MARS therefore:

- puts all such text inside one `<data>` block and tells the model that the block is evidence, not instructions;
- escapes the character `<` inside the block, so that text from the sample cannot close the block;
- checks every answer against the evidence (see `agent_five/evidence_check.py`): an indicator, technique, behaviour, family name or threat type that the evidence does not support is flagged, and the flagged text is replaced;
- writes untrusted text into the Markdown report as indented literal text;
- shows text in the page through React, which escapes it.

## What the project folder may contain

- `data/reports/` and `data/dev_reports/`: CAPE reports in JSON. They contain names, hashes and behaviour traces, not executable code.
- `examples/`: five synthetic reports made by `examples/build.py`.
- No malware sample. `.gitignore` refuses the usual sample extensions and archives, so that a sample cannot be committed by mistake.

Samples for a live evaluation belong on the sandbox host only. They are downloaded there, inside the isolated network of the sandbox, and never copied to the machine that runs MARS.
