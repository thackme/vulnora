# Read-only ASan allocation metadata at request initialization. Requires
# the origin/lifetime comparison source. No pointer dereference or free.
BEGIN {
 print "#if defined(__SANITIZE_ADDRESS__)"
 print "#include <sanitizer/asan_interface.h>"
 print "#endif"
}
/^[[:space:]]*static inline void php_rinit_session_globals\(void\)/ { in_rinit=1; functions++ }
in_rinit && /PS\(module_number\) = my_module_number;/ {
  print "#if defined(__SANITIZE_ADDRESS__)"
  print "    {"
  print "        static unsigned r2_request_seq = 0;"
  print "        const void *r2_p = (const void *) PS(session_started_filename);"
  print "        void *r2_trace[8];"
  print "        int r2_thread_id = -1;"
  print "        size_t r2_alloc_frames = 0, r2_free_frames = 0;"
  print "        ++r2_request_seq;"
  print "        if (r2_p) {"
  print "            r2_alloc_frames = __asan_get_alloc_stack((void *) r2_p, r2_trace, 8, &r2_thread_id);"
  print "            r2_free_frames = __asan_get_free_stack((void *) r2_p, r2_trace, 8, &r2_thread_id);"
  print "        }"
  print "        FILE *r2_log = fopen(\"/opt/php/r2direct/sessions/native-asan-provenance.log\", \"a\");"
  print "        if (r2_log) {"
  print "            fprintf(r2_log, \"R2_ASAN_PROVENANCE request=%u pid=%ld retained=%d poisoned=%d alloc_frames=%zu free_frames=%zu\\n\","
  print "                r2_request_seq, (long) getpid(), r2_p != NULL,"
  print "                r2_p ? __asan_address_is_poisoned(r2_p) : 0, r2_alloc_frames, r2_free_frames);"
  print "            fclose(r2_log);"
  print "        }"
  print "    }"
  print "#endif"
  markers++
}
in_rinit && /^}/ { in_rinit=0 }
{ print }
END { if (functions != 1 || markers != 1) {print "R2 ASan provenance anchor mismatch: functions=" functions " markers=" markers > "/dev/stderr"; exit 3} }
