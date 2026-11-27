# Extend the previously instrumented RINIT compare source without changing
# any native release, cleanup, request, or worker termination behavior.
function mark(tag) {
  print "#if defined(__SANITIZE_ADDRESS__)"
  print "    r2_lifetime_event(\"" tag "\");"
  print "#endif"
}
function helper() {
  print "#if defined(__SANITIZE_ADDRESS__)"
  print "static void r2_lifetime_event(const char *event) {"
  print "    const void *p = (const void *) PS(session_started_filename);"
  print "    int present = (p != NULL);"
  print "    int poisoned = present ? __asan_address_is_poisoned(p) : 0;"
  print "    FILE *out = fopen(\"/opt/php/r2direct/sessions/native-lifetime.log\", \"a\");"
  print "    if (out) {"
  print "        fprintf(out, \"R2_NATIVE_LIFETIME event=%s pid=%ld retained=%d poisoned=%d\\n\","
  print "            event, (long) getpid(), present, poisoned);"
  print "        fclose(out);"
  print "    }"
  print "}"
  print "#endif"
}
/^static inline void php_rinit_session_globals\(void\)/ {
  print "#if defined(__SANITIZE_ADDRESS__)"
  print "static void r2_lifetime_event(const char *event);"
  print "#endif"
  rinit=1; rinit_fn++
}
/^static inline void php_session_cleanup_filename\(void\)/ {
  helper()
  cleanup=1; cleanup_fn++
}
/^static void php_rshutdown_session_globals\(void\)/ { shutdown=1; shutdown_fn++ }
/^static zend_result php_session_initialize\(void\)/ { initialize=1; initialize_fn++ }
rinit && /^\{/ {
  print
  mark("rinit_begin")
  rinit_open++
  next
}
rinit && /^\}/ { print; rinit=0; next }
cleanup && /^\{/ {
  print
  mark("cleanup_entry")
  cleanup_open++
  next
}
shutdown && /^\{/ {
  print
  mark("rshutdown_enter")
  shutdown_open++
  next
}
# Instrument the actual existing release; no new dereference is introduced.
cleanup && /zend_string_release\(PS\(session_started_filename\)\);/ {
  mark("before_release")
  print
  mark("after_release")
  release_count++
  next
}
cleanup && /PS\(session_started_filename\) = NULL;/ {
  print
  mark("after_pointer_clear")
  cleared_count++
  next
}
shutdown && /php_session_cleanup_filename\(\);/ {
  mark("rshutdown_before_cleanup")
  print
  mark("rshutdown_after_cleanup")
  shutdown_cleanup++
  next
}
initialize && /php_session_cleanup_filename\(\);/ {
  mark("initialize_before_cleanup")
  print
  mark("initialize_after_cleanup")
  initialize_cleanup++
  next
}
cleanup && /^\}/ { mark("cleanup_exit"); print; cleanup=0; next }
shutdown && /^\}/ { print; shutdown=0; next }
initialize && /^\}/ { print; initialize=0; next }
{ print }
END {
  if (rinit_fn!=1 || rinit_open!=1 || cleanup_fn!=1 || shutdown_fn!=1 || initialize_fn!=1 || cleanup_open!=1 || shutdown_open!=1 || release_count!=1 || cleared_count!=1 || shutdown_cleanup!=1 || initialize_cleanup!=1) {
    print "R2 lifetime anchor mismatch: cleanup=" cleanup_fn ", shutdown=" shutdown_fn ", init=" initialize_fn ", release=" release_count ", clear=" cleared_count ", shutdown_call=" shutdown_cleanup ", init_call=" initialize_cleanup > "/dev/stderr"
    exit 3
  }
}
