# v0.99.18 — Benign multipart and request lifecycle review

Start the PHP development server on 127.0.0.1:8080 with document root lab. Run `./tools/Review-VulnoraMultipart-v09918.ps1` from the project directory. It makes exactly three ordinary requests to the dedicated loopback fixture, with a fixed text field and no file upload. It verifies the baseline, expected field parsing and a clean follow-up. It records session upload progress enabled and cleanup settings only if consistent. Unexpected results remain inconclusive; no vulnerability is claimed. No cookies or uploaded files are stored by the fixture. Do not expose the lab publicly.

Run the usual Go tests, vet and build. Aggregate its JSON alongside the prior runtime reports. Source origin identifies local fixture evidence; it is not engine-level proof. Actual upload cleanup, worker reuse, stale engine state and malformed multipart behavior remain unassessed. R2 remains open. Windows execution pending.
