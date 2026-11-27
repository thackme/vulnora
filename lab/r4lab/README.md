# R4 controlled PHP POST fixture (loopback only)

Place `reader.php` at a local, isolated test server path, e.g. `http://127.0.0.1:8080/r4lab/reader.php`. Do not expose publicly. The fixture sends no data to external systems and defines only a property-free object with an inert `__wakeup` marker.

Create `r4-control.json` locally (never embed credentials):

```json
{
  "action_url": "http://127.0.0.1:8080/r4lab/reader.php",
  "parameter": "serialized",
  "object_marker": "R4_OBJECT_WAKEUP_PROOF",
  "scalar_marker": "R4_SCALAR_SAFE_PROOF"
}
```

Place the fixture at `r4lab/reader.php`; scan the directory with `-u http://127.0.0.1:8080/r4lab/ -scope path -active -authorize-lab -r4-control-file r4-control.json -max-pages 4 -max-requests 30 -max-active-requests 12`.

For the negative control, remove the harmless wakeup `echo` from a copy of the fixture and rerun; the outcome must be `not_observed`. The expected 3 POST requests are one fixed object, one fixed scalar and one fixed malformed control. A positive proves only a specific lab wakeup event; it does not prove unsafe class availability, gadget chains or RCE. Never upload this fixture to a live application.
