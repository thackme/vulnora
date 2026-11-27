# Apply ONLY after the R2 lifetime instrumentation. Do not introduce reads,
# alter the control flow, or dereference PS(session_started_filename).
# These hooks log only when an existing duplicate-session warning is about
# to read the filename, and reuse the lifetime helper already compiled in.
{
    if (index($0, "Ignoring session_start() because a session has already been started (started from %s on line") > 0 && index($0, "ZSTR_VAL(PS(session_started_filename))") > 0) {
        print "#if defined(__SANITIZE_ADDRESS__)"
        print "            r2_lifetime_event(\"read_php_session_start_duplicate_notice\");"
        print "#endif"
        early++
    }
    if (index($0, "Ignoring session_start() because a session is already active (started from %s on line") > 0 && index($0, "ZSTR_VAL(PS(session_started_filename))") > 0) {
        print "#if defined(__SANITIZE_ADDRESS__)"
        print "            r2_lifetime_event(\"read_user_session_start_duplicate_notice\");"
        print "#endif"
        user++
    }
    print
}
END {
    if (early != 1 || user != 1) {
        print "R2 read-site anchor mismatch: internal=" early ", user=" user > "/dev/stderr"
        exit 3
    }
}
