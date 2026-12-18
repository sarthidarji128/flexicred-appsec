# Tasks 3–4 — Path Traversal / LFI (admin template feature)

The admin loan‑review console exposes a **"Generate letter from template"** field that is
concatenated into a server‑side file path. Supplying `../../` traversal sequences makes the
backend attempt to read arbitrary files, surfaced through a `java.io.IOException`
(`sun.nio.ch.UnixFileDispatcherImpl.read …`) in the response — confirming the user‑controlled
value reaches `Files.read()` without canonicalization or an allow‑list.

**Impact:** server‑side local file read / information disclosure from the admin origin, reachable
from the authenticated officer workflow.

**Fix:** resolve the template name against a fixed allow‑list; canonicalize and verify the final
path stays within the templates directory; never pass user input to `Files.read*`.

See `screenshots/` for the live admin portal, the traversal input, and the resulting stack trace.
