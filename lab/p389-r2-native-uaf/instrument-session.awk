# Insert a read-only diagnostic immediately before PHP's request-local session
# fields are reset.  Do not change the request lifecycle or cleanup logic.
/^[[:space:]]*PS\(module_number\) = my_module_number;/ {
    print "#if defined(__SANITIZE_ADDRESS__)"
    print "    {"
    print "        const void *r2_filename = (const void *) PS(session_started_filename);"
    print "        int r2_retained = r2_filename != NULL;"
    print "        int r2_poisoned = r2_retained ? __asan_address_is_poisoned(r2_filename) : 0;"
    print "        FILE *r2_out = fopen(\"/opt/php/r2direct/sessions/native-state.log\", \"a\");"
    print "        if (r2_out != NULL) {"
    print "            fprintf(r2_out, \"R2_NATIVE_RINIT pid=%ld retained=%d poisoned=%d\\n\","
    print "                (long) getpid(), r2_retained, r2_poisoned);"
    print "            fclose(r2_out);"
    print "        }"
    print "    }"
    print "#endif"
    seen++
}
{ print }
END { if (seen != 1) { print "expected one session RINIT anchor, found " seen > "/dev/stderr"; exit 2 } }
