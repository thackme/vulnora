# Two read-only markers bracketing php_rinit_session_globals().
# This includes the upstream fixed-version session filename reset inside the
# brackets, rather than observing only the incoming pre-initialization state.
function marker(phase) {
    print "#if defined(__SANITIZE_ADDRESS__)"
    print "    {"
    print "        const void *r2_filename = (const void *) PS(session_started_filename);"
    print "        int r2_retained = (r2_filename != NULL);"
    print "        int r2_poisoned = r2_retained ? __asan_address_is_poisoned(r2_filename) : 0;"
    print "        FILE *r2_out = fopen(\"/opt/php/r2direct/sessions/native-state.log\", \"a\");"
    print "        if (r2_out != NULL) {"
    print "            fprintf(r2_out, \"R2_NATIVE_RINIT phase=" phase " pid=%ld retained=%d poisoned=%d\\n\","
    print "                (long) getpid(), r2_retained, r2_poisoned);"
    print "            fclose(r2_out);"
    print "        }"
    print "    }"
    print "#endif"
}
/^[[:space:]]*static inline void php_rinit_session_globals\(void\)/ {
    if (in_rinit) { print "duplicate rinit function" > "/dev/stderr"; exit 2 }
    in_rinit=1
    function_count++
}
in_rinit && /^[[:space:]]*PS\(module_number\) = my_module_number;/ {
    marker("before")
    before_count++
}
in_rinit && /^}/ {
    marker("after")
    after_count++
    in_rinit=0
}
{ print }
END {
    if (function_count != 1 || before_count != 1 || after_count != 1) {
        print "R2 instrumentation anchor failure: function=" function_count " before=" before_count " after=" after_count > "/dev/stderr"
        exit 2
    }
}
