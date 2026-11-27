P368: OPTIONAL R3 PHP EXTENSION POLICY + RUNTIME SQLITE PREREQUISITE
================================================================
1. Copy the directories in this archive into D:\EST_Test\EST_3\vulnora,
   preserving paths. In particular, replace the matching source files and
   update the R3 lab fixture at lab\r3lab\upload.php from
   fixtures\r3-retrieval-bounded\r3lab\upload.php.
   (The ZIP contains the fixture in its source path; copy it to lab manually.)

2. Compile and validate only after copying files:
   go test ./... -count=1
   go vet ./...
   go build -o vulnora.exe ./cmd/vulnora

3. Update r3-retrieval-control.json to include:
   "php_extension_control": true
   Keep all existing approved action_url, parameter, accept_marker, reject_marker,
   retrieval_url and retrieval_marker fields unchanged.
   The fixture must be running at the approved loopback address.

4. Run the same approved R3 scan using your existing target/config. The optional
   PHP policy adds one POST; with retrieval enabled there are exactly FIVE active
   requests (baseline, accepted .txt, rejected .invalid, rejected .php PLAIN TEXT,
   retrieval). Without retrieval there are three. No PHP code is uploaded.

   .\vulnora.exe scan -u "http://127.0.0.1:8080/r3lab/" -active -authorize-lab -scope path -r3-control-file ".\r3-retrieval-control.json" -max-pages 4 -max-requests 30 -max-active-requests 12 -timeout 5s -output "p368-r3-php-policy.json"

5. Expected outcome: retrieval_and_php_extension_denied, five active probes,
   zero errors. A denied PHP extension is a policy check, not a demonstrated
   file execution vulnerability or guarantee for every upload endpoint.

6. Independent SQL chain PHP prerequisite (not patched into scanner):
   php --ini
   php -m | Select-String -Pattern "PDO|pdo_sqlite"
   php -r "var_dump(PDO::getAvailableDrivers());"

   PHP CLI may differ from PHP serving port 8080. For PHP built-in server, run
   the SAME `php.exe` with pdo_sqlite enabled. If XAMPP, confirm its PHP ini and
   uncomment `extension=pdo_sqlite` if installed; restart PHP server afterward.
   Do not infer a real SQL-stage result until the driver is available and the
   actual authorized lab chain has passed. Do not fabricate SQL results.

7. Safety: this patch deliberately uses fixed non-executable text content even
   for the .php filename; only explicitly approved HTTP loopback paths are sent.
   It does not test server-side code execution or memory/gadget exploitation.
